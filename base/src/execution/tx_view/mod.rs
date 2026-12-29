//! Read-only inputs for action execution. [`TxView`] exposes the environment,
//! address resolution, logs, execution origin. The executor
//! keeps the typed transaction so the same view works with any action set.

use field::{Address, Amount, Hash};
use sys::Ret;

use crate::action::{resolve_ptr, AddrOrPtr, ExecFrom};
use crate::consensus::MintParams;
use crate::params::ParamTable;
use crate::upgrade::UpgradeFlags;

mod gas;
pub use gas::GasMeter;

/// How this execution was reached (spec §9.5 / orchestrator decision): the
/// engine's commit entry carries it; it is not attached to packages.
/// `Sync` (fast sync) skips the prepare phase and trust-based signature
/// checks — never used for consensus-visible reads (see
/// [`Ledger::check_sign_data`](crate::ledger::Ledger::check_sign_data)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ExecMode {
    /// Full re-execution from genesis (rebuild path).
    #[default]
    Rebuild,
    /// Block replay from synced state (strict execution).
    Replay,
    /// Strict execution of a pending transaction on a disposable draft.
    Pending,
    /// Fast sync: trust the PoW chain, precheck only.
    Sync,
}

/// Per-transaction environment slice of the [`Env`] (no signature bytes:
/// signatures live on the transaction; verification goes through
/// [`Ledger::check_sign`](crate::ledger::Ledger::check_sign)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxEnv {
    /// Tx format type (1/2/3 standard shapes; 0 is the prelude body).
    pub ty: u8,
    /// Signer / default party (`None` intent endpoints resolve here).
    pub main: Address,
    /// Tx address table (`AddrOrPtr::Ptr` resolves here).
    pub addrs: Vec<Address>,
    /// Fee offered by the tx.
    pub fee: Amount,
}

impl TxEnv {
    pub fn new(policy: chain_policy::ChainPolicy) -> Self {
        TxEnv {
            ty: 1,
            main: policy.account_address([0; Address::SIZE]),
            addrs: Vec::new(),
            fee: Amount::zero(),
        }
    }
}

/// Protocol compatibility rules selected by the chain for a block height.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProtocolRules {
    /// Allow a HAC self-transfer without validating its amount or balance.
    pub skip_hac_self_transfer_balance_check: bool,
    /// Require a top-level `ChainAllow` on every standard transaction.
    pub require_chain_id: bool,
}

/// Full execution environment injected by the chain. The upgrade flags
/// arrive precomputed — the VM never compares heights. Execution
/// parameters are caller-passed; the exec path never falls back to
/// mainnet values (spec §8.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Env {
    pub address_policy: chain_policy::ChainPolicy,
    /// Chain identifier.
    pub chain_id: u32,
    /// Current block height.
    pub height: u64,
    /// Active upgrade flags at `height` (chain-computed, injected).
    pub flags: UpgradeFlags,
    /// Chain-selected compatibility rules at `height`.
    pub protocol_rules: ProtocolRules,
    /// Consensus parameter shape (values from the chain's consensus).
    pub mint_params: MintParams,
    /// How this execution was reached (fast sync skips prepare).
    pub mode: ExecMode,
    /// The executing block's hash (D10: block-level facts the old Env
    /// carried; `Hash::default()` outside a block context).
    pub block_hash: Hash,
    /// The executing block's author, when the chain has one (D10; drives
    /// the `BlockAuthorAddr` syscall, kind 0x0703).
    pub block_author: Option<Address>,
    /// Transaction environment.
    pub tx: TxEnv,
}

impl Env {
    pub fn decode_context(&self) -> chain_policy::DecodeContext<'_> {
        self.address_policy.context()
    }
    pub fn new(address_policy: chain_policy::ChainPolicy) -> Self {
        Env {
            chain_id: 0,
            address_policy: address_policy.clone(),
            height: 0,
            flags: UpgradeFlags::default(),
            protocol_rules: ProtocolRules::default(),
            mint_params: MintParams::default(),
            mode: ExecMode::default(),
            block_hash: Hash::default(),
            block_author: None,
            tx: TxEnv::new(address_policy),
        }
    }
}

/// One log entry emitted by actions or machines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    /// Log topic.
    pub topic: String,
    /// Log payload bytes.
    pub data: Vec<u8>,
}

pub trait TxView: Send {
    /// Execution environment (chain id, height, flags, mode, mint params,
    /// tx slice).
    fn env(&self) -> &Env;
    /// Unsaturated fee purity of the executing transaction (u232 per billing
    /// byte). Pricing must use the typed transaction's billing rules.
    fn fee_purity_checked(&self) -> Ret<u64> {
        Err(sys::errc(
            sys::codes::UNSUPPORTED,
            "transaction fee purity unavailable",
        ))
    }
    /// Caller-passed parameter table. `get::<T>()` errors when the section
    /// is missing — never a default.
    fn params(&self) -> &ParamTable;
    /// Resolve an address reference against the tx env (`Addr` passes
    /// through, `Ptr` indexes `env().tx.addrs`; out-of-range = not_found).
    fn resolve(&self, ptr: &AddrOrPtr) -> Ret<Address> {
        resolve_ptr(ptr, &self.env().tx.addrs)
    }
    /// Logs emitted so far.
    fn logs(&self) -> &[LogEntry];
    /// Current execution origin.
    fn exec_from(&self) -> ExecFrom;
}
