//! Chain-neutral type-0 transaction. Mainnet supplies its own `CoinbaseTx`
//! with additional witness fields. Both are the first transaction in a block.

use field::{Address, Amount, Decode, Encode, Fixed16, Hash, Reader, Uint1};
use sys::{codes, errc, Rerr, Ret};

use base::action::{ActScope, ActionConf};
use base::types::{MempoolPolicy, TxProtocol, TxSign};

#[cfg(feature = "execute")]
use base::ledger::Ledger;
#[cfg(feature = "execute")]
use base::types::TxExec;

/// The closed action set of the prelude: EMPTY. `TxProtocol` requires an
/// associated action type; this placeholder fails closed (kind 0 is the
/// reserved placeholder, `CALL_ONLY` + `MIN_TX_TYPE = u8::MAX` refuse every
/// origin, decode always errors) so the prelude can never carry an action.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PreludeNoAction;

impl field::Encode for PreludeNoAction {
    fn size(&self) -> usize {
        0
    }
    fn encode_to(&self, _out: &mut Vec<u8>) {}
}

impl<C: Copy> field::Decode<C> for PreludeNoAction {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(_buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        Err(errc(
            codes::INVALID_FORMAT,
            "the prelude body carries no actions",
        ))
    }
}

impl base::ActionWire for PreludeNoAction {
    const NAME: &'static str = "prelude_no_action";
}

impl ActionConf for PreludeNoAction {
    const KIND: u16 = 0;
    const SCOPE: ActScope = ActScope::CALL_ONLY;
    const MIN_TX_TYPE: u8 = u8::MAX;
}

/// The default type-0 prelude body (spec §5.2):
/// `ty(0) ‖ address(21) ‖ reward ‖ message(Fixed16) ‖ miner_nonce(32)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultPreludeTx {
    /// Wire type byte, always 0.
    pub ty: u8,
    /// Reward receiver (block author).
    pub address: Address,
    /// Block reward credited to `address` when the block prelude executes.
    pub reward: Amount,
    /// 16-byte block message.
    pub message: Fixed16,
    /// Miner nonce (opaque on non-PoW chains).
    pub miner_nonce: Hash,
}

impl Default for DefaultPreludeTx {
    fn default() -> Self {
        DefaultPreludeTx {
            ty: DefaultPreludeTx::TYPE,
            address: Address::default(),
            reward: Amount::mei(1),
            message: Fixed16::DEFAULT,
            miner_nonce: Hash::DEFAULT,
        }
    }
}

impl DefaultPreludeTx {
    /// Wire type of the prelude body.
    pub const TYPE: u8 = 0;

    /// Plain field-order constructor.
    pub fn new(address: Address, reward: Amount, message: Fixed16, miner_nonce: Hash) -> Self {
        DefaultPreludeTx {
            ty: Self::TYPE,
            address,
            reward,
            message,
            miner_nonce,
        }
    }
}

impl Encode for DefaultPreludeTx {
    fn size(&self) -> usize {
        Uint1::SIZE
            + self.address.size()
            + self.reward.size()
            + self.message.size()
            + self.miner_nonce.size()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        Uint1::from(self.ty).encode_to(out);
        self.address.encode_to(out);
        self.reward.encode_to(out);
        self.message.encode_to(out);
        self.miner_nonce.encode_to(out);
    }
}

impl Decode<chain_policy::DecodeContext<'_>> for DefaultPreludeTx {
    fn validate(&self, ctx: chain_policy::DecodeContext) -> sys::Ret<()> {
        self.address.validate(ctx)
    }
    fn decode(buf: &[u8], ctx: chain_policy::DecodeContext) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ctx);
        let ty: Uint1 = r.read()?;
        if ty.uint() != Self::TYPE {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!("prelude tx type must be {} got {}", Self::TYPE, ty.uint()),
            ));
        }
        let address: Address = r.read()?;
        let reward: Amount = r.read()?;
        let message: Fixed16 = r.read()?;
        let miner_nonce: Hash = r.read()?;
        Ok((
            DefaultPreludeTx {
                ty: ty.uint(),
                address,
                reward,
                message,
                miner_nonce,
            },
            r.used(),
        ))
    }
}

impl TxProtocol for DefaultPreludeTx {
    type Action = PreludeNoAction;

    fn ty(&self) -> u8 {
        Self::TYPE
    }

    fn main(&self) -> Address {
        self.address
    }

    fn addrs(&self) -> Vec<Address> {
        vec![self.address]
    }

    fn fee(&self) -> &Amount {
        Amount::zero_ref()
    }

    fn fee_pay(&self) -> Amount {
        Amount::zero()
    }

    fn fee_got(&self) -> Amount {
        Amount::zero()
    }

    fn author(&self) -> Option<Address> {
        Some(self.address)
    }

    fn block_reward(&self) -> Option<&Amount> {
        Some(&self.reward)
    }

    fn block_message(&self) -> Option<&Fixed16> {
        Some(&self.message)
    }

    fn fee_receiver(&self) -> Option<Address> {
        Some(self.address)
    }

    fn mempool_policy(&self) -> MempoolPolicy {
        // Spec §5.3: the prelude is forbidden from the mempool.
        MempoolPolicy::Forbidden
    }

    fn is_block_prelude(&self) -> bool {
        true
    }
}

impl TxSign for DefaultPreludeTx {
    /// Type-0 mirror: the full encoding (spec §7.1).
    fn id(&self) -> Hash {
        Hash::from(sys::calculate_hash(self.encode()))
    }

    /// Type 0: `hash` equals `id` (spec §7.1 table).
    fn hash(&self) -> Hash {
        self.id()
    }

    /// The prelude carries no signatures (spec §5.2: it is validated by
    /// consensus, not signed).
    fn req_sign(&self, _policy: &chain_policy::ChainPolicy) -> Ret<Vec<Address>> {
        Ok(Vec::new())
    }

    fn verify_signature(&self, _policy: &chain_policy::ChainPolicy) -> Rerr {
        Err(sys::errf!("cannot verify signature on prelude tx"))
    }
}

#[cfg(feature = "execute")]
impl TxExec for DefaultPreludeTx {
    /// Old `impl TransactionExecute for DefaultPreludeTx`: credit the reward
    /// to the address. No fee, no actions, no gas.
    ///
    /// E-I1 layout migration: the old chain credited the prelude reward
    /// through `hac_add` — the composite `0x0B ‖ address` record — so a
    /// positive reward rides `base::corestate::hac_add`. A zero reward is a no-op: the dev
    /// leaves produce zero-reward preludes every block (the reward was
    /// credited once at genesis), and a zero credit is value-identical to
    /// skipping it.
    fn execute(&self, ledger: &mut dyn Ledger) -> Rerr {
        if self.reward.is_positive() {
            base::corestate::hac_add(ledger.layer(), &self.address, &self.reward)?;
        }
        Ok(())
    }
}
