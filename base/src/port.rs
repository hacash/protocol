use std::any::Any;

use sys::{codes, errc, Rerr, Ret};

use crate::action::ResolvedTransfer;
use crate::contract_vm::{ContractDeployLeg, ContractMainCallLeg, ContractUpdateLeg, P2shProveLeg};
use crate::ledger::Ledger;
use crate::state::StateRead;
use crate::tx_view::TxView;
/// Side of a transfer hook (D25).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookSide {
    /// Authorize hook of the sender's contract/scriptmh address.
    Authorize,
    /// Receive hook of the receiving contract.
    Receive,
}

/// Verified unlock data, scoped to the current transaction.
#[derive(Clone, Debug, PartialEq)]
pub struct P2shUnlock {
    pub codeconf: u8,
    pub stuff: Vec<u8>,
    pub witness: Vec<u8>,
}

/// What a VM entry returns.
#[derive(Clone, Debug, PartialEq)]
pub enum VmRet {
    /// Returned values (main/abstract/sandbox calls).
    Values(Vec<vmwire::rt::Value>),
    /// Acknowledgement without values (deploys, hooks).
    Ack,
}

/// Outcome of one port entry: return values plus the gas the entry used
/// (entry accounting = usage difference, owned by the machine).
#[derive(Clone, Debug, PartialEq)]
pub struct EntryOutcome {
    /// Return values or acknowledgement.
    pub ret: VmRet,
    /// Gas consumed by this entry.
    pub gas_used: u64,
}

/// An owned snapshot of VM volatile state. Dropping it releases the
/// snapshot when the AST child commits or faults.
pub struct VmSnapshot(Box<dyn Any + Send>);

impl VmSnapshot {
    pub fn new(state: impl Any + Send) -> Self {
        Self(Box::new(state))
    }

    pub fn downcast<T: Any + Send>(self) -> Ret<T> {
        self.0
            .downcast::<T>()
            .map(|state| *state)
            .map_err(|_| sys::Error::fault("VM volatile snapshot has the wrong type"))
    }
}

/// The state of a transaction VM at an AST child boundary.
pub(crate) enum VmMark {
    Cold,
    Warm(VmSnapshot),
}

/// Transaction-level requests. In-machine calls stay inside the VM.
#[derive(Clone, Debug)]
pub enum VmRequest {
    Hook { transfer: ResolvedTransfer, side: HookSide },
    Deploy(ContractDeployLeg),
    Update(ContractUpdateLeg),
    Main(ContractMainCallLeg),
    Prove(P2shProveLeg),
}

/// Ledger-only host access for one VM entry. The transaction session and
/// its VM slot are outside this borrow.
pub struct VmHost<'a> {
    ledger: &'a mut dyn Ledger,
}

impl<'a> VmHost<'a> {
    pub fn new(ledger: &'a mut dyn Ledger) -> Self {
        Self { ledger }
    }

    pub fn ledger_mut(&mut self) -> &mut dyn Ledger {
        self.ledger
    }
}

/// A transaction's VM. The session holds the sole mutable VM borrow, and
/// callbacks receive a short host borrow.
pub trait Vm: Send {
    fn execute(&mut self, host: &mut VmHost<'_>, request: VmRequest) -> Ret<EntryOutcome>;
    fn snapshot(&mut self) -> Ret<VmSnapshot>;
    fn restore(&mut self, snap: VmSnapshot) -> Rerr;

    /// Restore the initial volatile state after first VM use in a reverted
    /// AST child. Keep the initialized VM, its warm state and charged gas.
    fn rollback_cold(&mut self) -> Rerr;

    /// Drain the transaction's in-VM deferred registry once, in LIFO order.
    fn drain_deferred(&mut self, _host: &mut VmHost<'_>) -> Rerr {
        Ok(())
    }
}

/// Result of a disposable main entry, before protocol gas and fee settlement.
pub struct VmSimulation {
    pub value: vmwire::rt::Value,
    pub compute: i64,
    pub resource: i64,
    pub storage: i64,
}

/// Selects a contract's persistent storage or status map.
pub enum ContractStateKind {
    Storage,
    Status,
}

pub struct ContractStateQuery<'a> {
    pub addr: &'a vmwire::rt::ContractAddress,
    pub kind: ContractStateKind,
    pub key: &'a vmwire::rt::Value,
}

pub enum ContractStateValue {
    Storage {
        value: vmwire::rt::Value,
        active: bool,
        recoverable: bool,
        live_rest: u64,
        recover_rest: u64,
    },
    Status(vmwire::rt::Value),
}

/// Chain-supplied configuration for starting a VM on first use.
pub trait VmFactory: Send + Sync {
    /// Query-only entry. A sandbox may return nonzero values to the caller.
    fn simulate_main(
        &self,
        _ledger: &mut dyn Ledger,
        _call: ContractMainCallLeg,
    ) -> Ret<VmSimulation> {
        Err(errc(codes::UNSUPPORTED, "VM does not support call simulation"))
    }

    fn read_contract_state(
        &self,
        _state: &dyn StateRead,
        _height: u64,
        _query: ContractStateQuery<'_>,
    ) -> Ret<ContractStateValue> {
        Err(errc(codes::UNSUPPORTED, "VM does not support contract state queries"))
    }

    fn create(&self, view: &dyn TxView) -> Ret<Box<dyn Vm>>;
}

enum VmInstance<'a> {
    Owned(Box<dyn Vm>),
    Borrowed(&'a mut dyn Vm),
}

/// One VM slot per transaction. Its factory is shared across transactions.
pub struct VmSlot<'a> {
    factory: Option<&'a dyn VmFactory>,
    instance: Option<VmInstance<'a>>,
}

impl<'a> VmSlot<'a> {
    pub fn empty() -> Self {
        Self { factory: None, instance: None }
    }

    pub fn lazy(factory: &'a dyn VmFactory) -> Self {
        Self { factory: Some(factory), instance: None }
    }

    pub fn borrowed(vm: &'a mut dyn Vm) -> Self {
        Self { factory: None, instance: Some(VmInstance::Borrowed(vm)) }
    }

    pub(crate) fn active(&mut self) -> Option<&mut (dyn Vm + '_)> {
        match self.instance.as_mut() {
            Some(VmInstance::Owned(vm)) => Some(vm.as_mut()),
            Some(VmInstance::Borrowed(vm)) => Some(&mut **vm),
            None => None,
        }
    }

    pub(crate) fn get_or_create(&mut self, view: &dyn TxView) -> Ret<&mut (dyn Vm + '_)> {
        if self.instance.is_none() {
            let factory = self.factory.ok_or_else(no_vm)?;
            self.instance = Some(VmInstance::Owned(factory.create(view)?));
        }
        self.active().ok_or_else(no_vm)
    }
}

fn no_vm() -> sys::Error {
    sys::Error::fault_origin(
        sys::origin::NO_PORT,
        "vm not supported by this chain (no vm assigner registered)",
    )
}
