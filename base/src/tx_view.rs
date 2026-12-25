//! Read-only transaction view (spec §8.1, level 1).
//!
//! [`TxView`] is the `&self` half of execution: chain env (height,
//! consensus flags, execution mode, parameters), the current transaction's
//! environment slice, address resolution, the log buffer, the current
//! [`ExecFrom`], and reads of the transaction-scoped P2SH witness map.
//! Nothing here mutates state or touches the VM port. The view stays
//! UNTYPED (contract 5): no associated transaction type on the
//! dyn-exposed traits — the typed transaction is held by the exec flow.

use field::{Address, Amount, Hash};
use sys::Ret;

use crate::action::{resolve_ptr, AddrOrPtr, ExecFrom};
use crate::consensus::MintParams;
use crate::params::ParamTable;
use crate::port::P2shUnlock;
use crate::upgrade::UpgradeFlags;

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

impl Default for TxEnv {
    fn default() -> Self {
        TxEnv {
            ty: 1,
            main: Address::default(),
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

impl Default for Env {
    fn default() -> Self {
        Env {
            chain_id: 0,
            height: 0,
            flags: UpgradeFlags::default(),
            protocol_rules: ProtocolRules::default(),
            mint_params: MintParams::default(),
            mode: ExecMode::default(),
            block_hash: Hash::default(),
            block_author: None,
            tx: TxEnv::default(),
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

/// Gas meter of one transaction execution (spec §8.4): i64 accounting with
/// the old `TxGasMeter` state machine.
///
/// ## Split of responsibilities
///
/// The meter owns ONLY the counter state machine (`initialize` / `charge` /
/// `rebate` / `settle`, including their error strings). The ESCROW —
/// pre-debiting the max burn from the main account at type-3 initialize and
/// refunding `max_charge - used` at settle — is the protocol layer's job
/// (old `gas_initialize_on` / `gas_refund_on` in the old protocol crate's exec/gas.rs):
/// balance operations need the pricing table (`purity_fee`/`purity_size`,
/// u232) and the settlement unit (u238), which are chain parameters this
/// meter deliberately never reads. The protocol computes the max-burn
/// `Amount` from the decoded budget, drives the balances, and calls
/// [`GasMeter::initialize`] / [`GasMeter::settle`] for the counter half.
///
/// Transactions start with an uninitialized meter. Only type 3 with a
/// positive budget initializes it. Sandboxes can supply a running meter.
#[derive(Clone, Copy, Debug)]
pub struct GasMeter {
    running: bool,
    /// Set by [`Self::settle`]: the tx already burned its gas; further
    /// charges fail with "gas already settled".
    settled: bool,
    remaining: i64,
    used: i64,
    /// Returned gas. An AST revert restores this counter and leaves `used`
    /// charged (spec §8.9: charged gas is never refunded).
    rebated: i64,
}

impl GasMeter {
    /// Running meter for standalone simulations and tests.
    pub fn new(limit: i64) -> Self {
        GasMeter {
            running: true,
            settled: false,
            remaining: limit.max(0),
            used: 0,
            rebated: 0,
        }
    }

    /// Unstarted transaction meter. Positive charges fail with
    /// "gas not initialized" until [`Self::initialize`] runs.
    pub fn unstarted() -> Self {
        GasMeter {
            running: false,
            settled: false,
            remaining: 0,
            used: 0,
            rebated: 0,
        }
    }

    /// Counter half of type-3 initialization (spec §8.6 step 4). The
    /// protocol performs the balance escrow BEFORE calling this. `budget
    /// <= 0` is "gas budget invalid"; re-initializing is "gas already
    /// initialized"; after a settle it is "gas already settled".
    pub fn initialize(&mut self, budget: i64) -> sys::Rerr {
        if budget <= 0 {
            return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas budget invalid"));
        }
        if self.running {
            return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas already initialized"));
        }
        if self.settled {
            return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas already settled"));
        }
        self.running = true;
        self.remaining = budget;
        self.used = 0;
        self.rebated = 0;
        Ok(())
    }

    /// Charge `gas` (old `TxGasMeter::charge` semantics and error strings).
    /// Failed charges leave the meter untouched (an over-budget charge is
    /// rejected, not partially applied).
    pub fn charge(&mut self, gas: i64) -> sys::Rerr {
        if gas < 0 {
            return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas cost invalid"));
        }
        if gas == 0 {
            return Ok(());
        }
        if !self.running {
            return Err(self.not_running_error());
        }
        let next = match self.remaining.checked_sub(gas) {
            Some(n) => n,
            None => return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas has run out")),
        };
        if next < 0 {
            return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas has run out"));
        }
        self.remaining = next;
        self.used = self
            .used
            .checked_add(gas)
            .ok_or_else(|| sys::errc(sys::codes::OUT_OF_GAS, "gas has run out"))?;
        Ok(())
    }

    /// Record returned gas (old `TxGasMeter::rebate`). Charges already
    /// taken stay on [`Self::used`]; the rebate only shifts
    /// [`Self::used_net`].
    pub fn rebate(&mut self, gas: i64) -> sys::Rerr {
        if gas < 0 {
            return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas refund invalid"));
        }
        if !self.running {
            return Err(self.not_running_error());
        }
        if gas == 0 {
            return Ok(());
        }
        self.rebated = self
            .rebated
            .checked_add(gas)
            .ok_or_else(|| sys::errc(sys::codes::OUT_OF_GAS, "gas refund overflow"))?;
        Ok(())
    }

    /// Counter half of the type-3 settle: stops the meter, marks it
    /// settled and returns `used_net()` for the protocol to convert into
    /// the u238 burn and the refund (the escrow half). Errors keep the old
    /// semantics: never running = "gas not initialized", double settle =
    /// "gas already settled".
    pub fn settle(&mut self) -> Ret<i64> {
        if !self.running {
            return Err(self.not_running_error());
        }
        self.running = false;
        self.settled = true;
        Ok(self.used_net())
    }

    /// Net usage for settlement: `used - min(rebated, used)`.
    pub fn used_net(&self) -> i64 {
        let cut = self.rebated.min(self.used);
        self.used - cut
    }

    /// Whether the meter accepts charges right now.
    pub fn running(&self) -> bool {
        self.running
    }

    /// Whether [`Self::settle`] already ran.
    pub fn settled(&self) -> bool {
        self.settled
    }

    /// Gas consumed so far (gross; rebates do not reduce this).
    pub fn used(&self) -> i64 {
        self.used
    }

    /// Budget left (0 once exhausted or before initialization).
    pub fn remaining(&self) -> i64 {
        if self.running {
            self.remaining
        } else {
            0
        }
    }

    /// Gas returned so far.
    pub fn rebated(&self) -> i64 {
        self.rebated
    }

    /// Snapshot of [`Self::rebated`] for an AST child.
    pub fn rebated_checkpoint(&self) -> i64 {
        self.rebated
    }

    /// Roll the rebate counter back. Does not refund `used`.
    pub fn restore_rebated(&mut self, snap: i64) {
        self.rebated = snap;
    }

    fn not_running_error(&self) -> sys::Error {
        if self.settled {
            sys::errc(sys::codes::OUT_OF_GAS, "gas already settled")
        } else {
            sys::errc(sys::codes::OUT_OF_GAS, "gas not initialized")
        }
    }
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
    /// Read a transaction-scoped P2SH witness record.
    fn p2sh_unlock(&self, addr: &Address) -> Ret<Option<P2shUnlock>>;
    /// Number of P2SH unlock records registered by the current transaction.
    /// The prove leg uses this count to enforce the witness limit.
    fn p2sh_count(&self) -> usize;
    /// Current execution origin.
    fn exec_from(&self) -> ExecFrom;
}

#[cfg(test)]
mod tests {
    use super::*;
    use sys::codes;

    /// Soft meter: charges up to the limit, exhaustion is out_of_gas,
    /// charges never shrink (the attempted over-charge is rejected whole).
    #[test]
    fn gas_meter_soft_exhaustion() {
        let mut g = GasMeter::new(10);
        assert!(g.running());
        assert!(!g.settled());
        assert_eq!(g.used(), 0);
        assert_eq!(g.remaining(), 10);
        g.charge(4).unwrap();
        assert_eq!(g.used(), 4);
        assert_eq!(g.remaining(), 6);
        let e = g.charge(7).unwrap_err();
        assert!(e.is(codes::OUT_OF_GAS), "got {:?}", e);
        assert_eq!(e.msg, "gas has run out");
        assert_eq!(g.used(), 4, "rejected charge leaves the meter untouched");
        assert_eq!(g.remaining(), 6);
        g.charge(6).unwrap();
        assert_eq!(g.remaining(), 0);
        assert_eq!(g.used(), 10);
        assert_eq!(g.used_net(), 10);
    }

    /// Old error strings: negative charge, uninitialized, settled.
    #[test]
    fn gas_meter_error_strings() {
        let mut g = GasMeter::unstarted();
        let e = g.charge(1).unwrap_err();
        assert_eq!(e.msg, "gas not initialized");
        let e = g.charge(-1).unwrap_err();
        assert_eq!(e.msg, "gas cost invalid");
        g.initialize(10).unwrap();
        let e = g.initialize(10).unwrap_err();
        assert_eq!(e.msg, "gas already initialized");
        g.charge(3).unwrap();
        g.rebate(2).unwrap();
        assert_eq!(g.used(), 3);
        assert_eq!(g.used_net(), 1);
        assert_eq!(g.settle().unwrap(), 1);
        assert!(g.settled());
        let e = g.charge(1).unwrap_err();
        assert_eq!(e.msg, "gas already settled");
        let e = g.settle().unwrap_err();
        assert_eq!(e.msg, "gas already settled");
        let e = g.rebate(-1).unwrap_err();
        assert_eq!(e.msg, "gas refund invalid");
    }

    /// Zero budget initialization is invalid; settle on an unstarted meter
    /// is "gas not initialized"; rebate overflow is a fault-grade error.
    #[test]
    fn gas_meter_initialize_and_settle_edges() {
        let mut g = GasMeter::unstarted();
        let e = g.initialize(0).unwrap_err();
        assert_eq!(e.msg, "gas budget invalid");
        let e = g.settle().unwrap_err();
        assert_eq!(e.msg, "gas not initialized");
        g.initialize(5).unwrap();
        g.charge(5).unwrap();
        g.rebate(1).unwrap();
        g.rebate(i64::MAX).unwrap_err();
        assert_eq!(g.rebated(), 1, "failed rebate leaves the counter");
        assert_eq!(g.settle().unwrap(), 4);
    }

    /// AST revert law: restore_rebated rolls the rebate back and keeps
    /// `used` charged.
    #[test]
    fn gas_meter_ast_revert_restores_rebates_only() {
        let mut g = GasMeter::new(100);
        g.charge(30).unwrap();
        g.rebate(10).unwrap();
        let cp = g.rebated_checkpoint();
        g.charge(20).unwrap();
        g.rebate(5).unwrap();
        assert_eq!(g.used_net(), 35);
        g.restore_rebated(cp);
        assert_eq!(g.used(), 50, "charged gas stays charged");
        assert_eq!(g.rebated(), 10);
        assert_eq!(g.used_net(), 40);
    }

    /// ExecMode defaults and Env/TxEnv default shapes.
    #[test]
    fn env_default_shape() {
        let env = Env::default();
        assert_eq!(env.mode, ExecMode::Rebuild);
        assert_eq!(env.tx.ty, 1);
        assert!(env.tx.fee.is_zero());
        assert_eq!(env.tx.addrs.len(), 0);
        assert!(env.tx.main.is_privkey());
        // D10: block-level facts default to an absent author and a zero
        // hash outside a block context.
        assert_eq!(env.block_hash, Hash::default());
        assert_eq!(env.block_author, None);
    }
}
