//! Runtime host calls and frame metadata.

use crate::action::HookList;
use crate::ledger::Ledger;
use field::Address;
use sys::Ret;
use vmwire::rt::{ContractAddress, ExecCtx};
/// Ext-A allowed-call policy (old `VmHostAllowedPolicy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtPolicy {
    /// Any non-pure call site.
    Any,
    /// Main entry, Edit effect, call depth 0 only (transfer ACTION hosts).
    TopOnly,
    /// Edit or View call sites (not Pure).
    ViewOnly,
    /// Edit effect at any entry kind or call depth.
    EditOnly,
}

/// The active HVM frame at the runtime host instruction.
///
/// HVM supplies these values from its frame bindings and execution context.
/// The instruction body is a separate, caller-controlled argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostFrame {
    /// Address used for the active frame's state access.
    pub context_addr: Address,
    /// Contract whose context the frame uses, if any.
    pub this_contract: Option<ContractAddress>,
    /// Contract that owns the running code, if any.
    pub code_contract: Option<ContractAddress>,
    /// Entry kind, effect, and call depth.
    pub exec: ExecCtx,
}

/// Runtime Ext-A row metadata (old `VmHostActionDef`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtSpec {
    pub policy: ExtPolicy,
    pub ret: vmwire::rt::ValueTy,
}

/// Runtime Ext-A call result: extra gas to charge, return payload
/// bytes (old `ActOut.ret`), and in-machine hooks (resolved).
#[derive(Clone, Debug)]
pub struct ExtCallOut {
    pub gas: u32,
    pub ret: Vec<u8>,
    pub hooks: HookList,
}

/// Ext-A: chain-side action table.
pub trait HostBridge: Send + Sync {
    fn ext_spec(&self, _kind: u16) -> Ret<Option<ExtSpec>> {
        Ok(None)
    }

    /// Raw Ext-A ABI: body excludes the two-byte kind. The host must decode
    /// the complete body and reject malformed or trailing bytes before execution.
    fn ext_call(
        &self,
        _ctx: &mut dyn Ledger,
        _frame: &HostFrame,
        _kind: u16,
        _body: Vec<u8>,
    ) -> Ret<ExtCallOut> {
        Err(sys::errc(sys::codes::UNSUPPORTED, "host action unavailable"))
    }
}
