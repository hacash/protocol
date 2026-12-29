//! Read, sign and (with the execute feature) execute a transaction.

use super::MempoolPolicy;
#[cfg(feature = "execute")]
use crate::ledger::Ledger;
use crate::ActionConf;
use field::{
    AddrOrList, Address, Amount, Decode, Encode, Fixed16, Hash, Sign, Timestamp, UNIT_SHUO,
};
use sys::{Rerr, Ret};

/// Read-only transaction semantics trait (spec §5.4, old
/// `Transaction` trait; members correspond item by item).
pub trait TxProtocol:
    Encode + for<'p> Decode<chain_policy::DecodeContext<'p>> + Send + Sync
{
    /// The closed action set this transaction carries (the leaf
    /// enum, used through its `ActionConf` impl only).
    type Action: ActionConf;

    /// Wire type byte (0 prelude, 1/2/3 standard).
    fn ty(&self) -> u8;
    /// The main (first) address.
    fn main(&self) -> Address;
    /// The full address table.
    fn addrs(&self) -> Vec<Address> {
        vec![self.main()]
    }
    /// The wire `AddrOrList` shape when preserved.
    fn addrlist(&self) -> Option<AddrOrList> {
        None
    }
    /// Offered fee.
    fn fee(&self) -> &Amount;
    /// Fee actually paid by the main account (default: the offered fee).
    fn fee_pay(&self) -> Amount {
        self.fee().clone()
    }
    /// Fee received by the miner after the extra9 discount (default:
    /// the offered fee).
    fn fee_got(&self) -> Amount {
        self.fee().clone()
    }
    /// Activation flags this transaction requires (union of the
    /// actions' flags).
    fn required_flags(&self) -> u64 {
        0
    }
    /// Transaction timestamp.
    fn timestamp(&self) -> &Timestamp {
        Timestamp::zero_ref()
    }
    /// The typed action list.
    fn actions(&self) -> &[Self::Action] {
        &[]
    }
    /// Signature items.
    fn signs(&self) -> &[Sign] {
        &[]
    }
    /// Author (reward receiver candidate) when meaningful.
    fn author(&self) -> Option<Address> {
        None
    }
    /// Block reward of the prelude.
    fn block_reward(&self) -> Option<&Amount> {
        None
    }
    /// Block message of the prelude.
    fn block_message(&self) -> Option<&Fixed16> {
        None
    }
    /// Fee receiver.
    fn fee_receiver(&self) -> Option<Address> {
        self.author()
    }
    /// Mempool admission policy.
    fn mempool_policy(&self) -> MempoolPolicy {
        MempoolPolicy::Allowed
    }
    /// True for the block prelude body.
    fn is_block_prelude(&self) -> bool {
        false
    }
    /// Raw `gas_max` wire byte (None for bodies without the field).
    /// The zero rules are precheck findings on top of this reader.
    fn gas_max_byte(&self) -> Option<u8> {
        None
    }
    /// Raw `ano_mark` wire byte (None for bodies without the field).
    fn ano_mark_byte(&self) -> Option<u8> {
        None
    }
    /// Size used for fee purity / gas pricing. Type 3 uses the
    /// canonical SignW2 size (spec §5.1).
    fn billing_size(&self, _policy: &chain_policy::ChainPolicy) -> Ret<usize> {
        Ok(Encode::size(self))
    }
    /// Fee purity in the chain pricing unit (u232 per billing byte),
    /// SATURATED to `u64::MAX` (mempool ordering view). `Err` from
    /// billing/unit conversion reads as 0 — decoding never fails on
    /// it (spec §5.3).
    fn fee_purity(&self, _policy: &chain_policy::ChainPolicy) -> u64 {
        0
    }
    /// Fee purity explicitly in `unit` sub-units:
    /// `fee_got / billing_size`, saturated to `u64::MAX` (old
    /// `fee_purity_in`).
    fn fee_purity_in(&self, unit: u8, policy: &chain_policy::ChainPolicy) -> u64 {
        let Ok(size) = self.billing_size(policy) else {
            return 0;
        };
        if size == 0 {
            return 0;
        }
        let fee = self.fee_got().to_unit_u128(unit).unwrap_or(u128::MAX);
        (fee / size as u128).min(u64::MAX as u128) as u64
    }
    /// Unsaturated fee purity in the chain pricing unit (u232 per
    /// billing byte). Errors instead of saturating when the quotient
    /// exceeds `u64::MAX` (~1844 HAC/byte): consensus protocol-fee
    /// pricing must use this variant (spec §5.3).
    fn fee_purity_checked(&self, policy: &chain_policy::ChainPolicy) -> Ret<u64> {
        let size = self.billing_size(policy)?;
        if size == 0 {
            return Ok(0);
        }
        let fee = self.fee_got().to_unit_u128(UNIT_SHUO)?;
        let purity = fee / size as u128;
        u64::try_from(purity).map_err(|_| {
            sys::Error::fault(format!(
                "tx fee purity {} overflows u64 (unit {})",
                purity, UNIT_SHUO
            ))
        })
    }
}

/// Offline hashing/signing semantics (spec §5.4, old
/// `TransactionSign`): tx hashes, required signer set, signature
/// verification. No state needed — the SDK's inspect/attach surface
/// builds on this view.
pub trait TxSign: TxProtocol {
    /// Transaction ID (spec §7.1).
    fn id(&self) -> Hash;
    /// Fee-carrying hash mirror (spec §7.1). Default equals `id`
    /// (the prelude shape).
    fn hash(&self) -> Hash {
        self.id()
    }
    /// Required signer set (spec §5.1 table; type 3 returns the
    /// sorted deterministic set D). The signer-cap rule is a separate
    /// parameterized precheck ([`super::StandardTx::validate_signer_limit`]).
    fn req_sign(&self, _policy: &chain_policy::ChainPolicy) -> Ret<Vec<Address>> {
        Ok(vec![self.main()])
    }
    /// Verify the attached signatures (spec §5.1 verify rules).
    fn verify_signature(&self, policy: &chain_policy::ChainPolicy) -> Rerr;
}

/// Consensus execution view (spec §5.4, old `TransactionExecute`).
/// Defined here under the `execute` feature; the seven-step flow of
/// spec §8.6 is implemented by the protocol crate against this
/// signature.
#[cfg(feature = "execute")]
pub trait TxExec: TxSign {
    fn execute(&self, ledger: &mut dyn Ledger) -> Rerr;
}
