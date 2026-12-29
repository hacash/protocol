//! Select the transaction variant by its leading type byte and dispatch its read/sign operations.

use super::{
    MempoolPolicy, StandardTx, TxProtocol, TxSign, TX_TYPE_1, TX_TYPE_2, TX_TYPE_3, TX_TYPE_PRELUDE,
};
use crate::ActionConf;
use field::{AddrOrList, Address, Amount, Decode, Encode, Fixed16, Hash, Sign, Timestamp};
use sys::{codes, errc, Rerr, Ret};

/// The transaction envelope (spec §5): the chain's type-0 prelude
/// body (`Prelude`) or a standard user transaction (`Standard`).
/// One chain has exactly one prelude body, chosen by the leaf.
#[derive(Clone, Debug)]
pub enum Transaction<A, T0> {
    /// Type-0 block prelude body (`DefaultPreludeTx` in protocol,
    /// `CoinbaseTx` in mint). Its encoding starts with byte 0.
    Prelude(T0),
    /// Standard user transaction (wire types 1/2/3).
    Standard(StandardTx<A>),
}

impl<A: ActionConf + PartialEq, T0: PartialEq> PartialEq for Transaction<A, T0> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Prelude(a), Self::Prelude(b)) => a == b,
            (Self::Standard(a), Self::Standard(b)) => a == b,
            _ => false,
        }
    }
}

impl<A: ActionConf + Eq, T0: Eq> Eq for Transaction<A, T0> {}

impl<A: ActionConf, T0: Encode> Encode for Transaction<A, T0> {
    fn size(&self) -> usize {
        match self {
            Self::Prelude(t0) => t0.size(),
            Self::Standard(tx) => tx.size(),
        }
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        match self {
            Self::Prelude(t0) => t0.encode_to(out),
            Self::Standard(tx) => tx.encode_to(out),
        }
    }
}

impl<A: ActionConf, T0: for<'p> Decode<chain_policy::DecodeContext<'p>>>
    Decode<chain_policy::DecodeContext<'_>> for Transaction<A, T0>
{
    fn validate(&self, ctx: chain_policy::DecodeContext) -> sys::Ret<()> {
        match self {
            Self::Prelude(t) => t.validate(ctx),
            Self::Standard(t) => t.validate(ctx),
        }
    }
    fn decode(buf: &[u8], ctx: chain_policy::DecodeContext) -> Ret<(Self, usize)> {
        let Some(&ty) = buf.first() else {
            return Err(errc(
                codes::INVALID_FORMAT,
                "buffer too short for transaction",
            ));
        };
        match ty {
            TX_TYPE_PRELUDE => {
                let (t0, used) = T0::decode(buf, ctx)?;
                Ok((Self::Prelude(t0), used))
            }
            TX_TYPE_1 | TX_TYPE_2 | TX_TYPE_3 => {
                let (tx, used) = StandardTx::<A>::decode(buf, ctx)?;
                Ok((Self::Standard(tx), used))
            }
            other => Err(errc(
                codes::INVALID_FORMAT,
                format!("transaction type {} not supported", other),
            )),
        }
    }
}

impl<A: ActionConf, T0: TxProtocol> TxProtocol for Transaction<A, T0> {
    type Action = A;

    fn ty(&self) -> u8 {
        match self {
            Self::Prelude(t0) => t0.ty(),
            Self::Standard(tx) => tx.ty(),
        }
    }

    fn main(&self) -> Address {
        match self {
            Self::Prelude(t0) => t0.main(),
            Self::Standard(tx) => tx.main(),
        }
    }

    fn addrs(&self) -> Vec<Address> {
        match self {
            Self::Prelude(t0) => t0.addrs(),
            Self::Standard(tx) => tx.addrs(),
        }
    }

    fn addrlist(&self) -> Option<AddrOrList> {
        match self {
            Self::Prelude(t0) => t0.addrlist(),
            Self::Standard(tx) => tx.addrlist(),
        }
    }

    fn fee(&self) -> &Amount {
        match self {
            Self::Prelude(t0) => t0.fee(),
            Self::Standard(tx) => tx.fee(),
        }
    }

    fn fee_pay(&self) -> Amount {
        match self {
            Self::Prelude(t0) => t0.fee_pay(),
            Self::Standard(tx) => tx.fee_pay(),
        }
    }

    fn fee_got(&self) -> Amount {
        match self {
            Self::Prelude(t0) => t0.fee_got(),
            Self::Standard(tx) => tx.fee_got(),
        }
    }

    fn required_flags(&self) -> u64 {
        match self {
            Self::Prelude(t0) => t0.required_flags(),
            Self::Standard(tx) => tx.required_flags(),
        }
    }

    fn timestamp(&self) -> &Timestamp {
        match self {
            Self::Prelude(t0) => t0.timestamp(),
            Self::Standard(tx) => tx.timestamp(),
        }
    }

    fn actions(&self) -> &[A] {
        match self {
            Self::Prelude(_) => &[],
            Self::Standard(tx) => tx.actions(),
        }
    }

    fn signs(&self) -> &[Sign] {
        match self {
            Self::Prelude(t0) => t0.signs(),
            Self::Standard(tx) => tx.signs(),
        }
    }

    fn author(&self) -> Option<Address> {
        match self {
            Self::Prelude(t0) => t0.author(),
            Self::Standard(tx) => tx.author(),
        }
    }

    fn block_reward(&self) -> Option<&Amount> {
        match self {
            Self::Prelude(t0) => t0.block_reward(),
            Self::Standard(tx) => tx.block_reward(),
        }
    }

    fn block_message(&self) -> Option<&Fixed16> {
        match self {
            Self::Prelude(t0) => t0.block_message(),
            Self::Standard(tx) => tx.block_message(),
        }
    }

    fn fee_receiver(&self) -> Option<Address> {
        match self {
            Self::Prelude(t0) => t0.fee_receiver(),
            Self::Standard(tx) => tx.fee_receiver(),
        }
    }

    fn mempool_policy(&self) -> MempoolPolicy {
        match self {
            Self::Prelude(t0) => t0.mempool_policy(),
            Self::Standard(tx) => tx.mempool_policy(),
        }
    }

    fn is_block_prelude(&self) -> bool {
        match self {
            Self::Prelude(t0) => t0.is_block_prelude(),
            Self::Standard(tx) => tx.is_block_prelude(),
        }
    }

    fn gas_max_byte(&self) -> Option<u8> {
        match self {
            Self::Prelude(t0) => t0.gas_max_byte(),
            Self::Standard(tx) => tx.gas_max_byte(),
        }
    }

    fn ano_mark_byte(&self) -> Option<u8> {
        match self {
            Self::Prelude(t0) => t0.ano_mark_byte(),
            Self::Standard(tx) => tx.ano_mark_byte(),
        }
    }

    fn billing_size(&self, policy: &chain_policy::ChainPolicy) -> Ret<usize> {
        match self {
            Self::Prelude(t0) => t0.billing_size(policy),
            Self::Standard(tx) => tx.billing_size(policy),
        }
    }

    fn fee_purity(&self, policy: &chain_policy::ChainPolicy) -> u64 {
        match self {
            Self::Prelude(t0) => t0.fee_purity(policy),
            Self::Standard(tx) => tx.fee_purity(policy),
        }
    }

    fn fee_purity_checked(&self, policy: &chain_policy::ChainPolicy) -> Ret<u64> {
        match self {
            Self::Prelude(t0) => t0.fee_purity_checked(policy),
            Self::Standard(tx) => tx.fee_purity_checked(policy),
        }
    }
}

impl<A: ActionConf, T0: TxSign> TxSign for Transaction<A, T0> {
    fn id(&self) -> Hash {
        match self {
            // Prelude mirror: the full encoding (spec §7.1 type 0).
            Self::Prelude(t0) => t0.id(),
            Self::Standard(tx) => tx.id(),
        }
    }

    fn hash(&self) -> Hash {
        match self {
            // Prelude: equals id() (spec §7.1 type 0 row).
            Self::Prelude(t0) => t0.hash(),
            Self::Standard(tx) => tx.hash(),
        }
    }

    fn req_sign(&self, policy: &chain_policy::ChainPolicy) -> Ret<Vec<Address>> {
        match self {
            Self::Prelude(t0) => t0.req_sign(policy),
            Self::Standard(tx) => tx.req_sign(policy),
        }
    }

    fn verify_signature(&self, policy: &chain_policy::ChainPolicy) -> Rerr {
        match self {
            Self::Prelude(t0) => t0.verify_signature(policy),
            Self::Standard(tx) => tx.verify_signature(policy),
        }
    }
}
