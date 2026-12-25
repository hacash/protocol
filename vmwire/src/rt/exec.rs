//! Execution shapes around the call stack, ported from `old/vm/src/rt/exec.rs`
//! (`EntryKind`, `ExecCtx`, `FrameBindings`, `CallExit`). The old intent-scope
//! aliases (`BoundIntentId` / `IntentScope`) are carried here too; the scope
//! is the per-frame intent binding stack base threaded through entries and
//! calls.

use std::sync::Arc;

use field::Address;

use super::error::{itr_err_code, ItrErrCode, VmrtErr, VmrtRes};
use super::value::ContractAddress;

/// Old `EntryKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntryKind {
    #[default]
    Main,
    P2sh,
    Abst,
}

impl EntryKind {
    /// Old `EntryKind::call_base`: the entry base gas, charged at ENTRY END
    /// (old `settle_entry_return_cost`), on success and failure alike.
    pub fn call_base(self, main: i64, p2sh: i64, abst: i64) -> i64 {
        match self {
            EntryKind::Main => main,
            EntryKind::P2sh => p2sh,
            EntryKind::Abst => abst,
        }
    }

    /// Old `EntryKind::root_exec`.
    pub const fn root_exec(self) -> ExecCtx {
        match self {
            EntryKind::Main => ExecCtx::main(),
            EntryKind::P2sh => ExecCtx::p2sh(),
            EntryKind::Abst => ExecCtx::abst(),
        }
    }
}

/// Old `ExecCtx`: entry kind + effect + call depth of ONE frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecCtx {
    pub entry: EntryKind,
    pub effect: super::callsite::EffectMode,
    pub call_depth: usize,
}

impl Default for ExecCtx {
    fn default() -> Self {
        Self::main()
    }
}

impl ExecCtx {
    pub const fn new(entry: EntryKind, effect: super::callsite::EffectMode, call_depth: usize) -> Self {
        ExecCtx {
            entry,
            effect,
            call_depth,
        }
    }

    pub const fn main() -> Self {
        Self::new(EntryKind::Main, super::callsite::EffectMode::Edit, 0)
    }

    pub const fn p2sh() -> Self {
        Self::new(EntryKind::P2sh, super::callsite::EffectMode::Edit, 0)
    }

    pub const fn abst() -> Self {
        Self::new(EntryKind::Abst, super::callsite::EffectMode::Edit, 1)
    }

    pub const fn is_outer_entry(self) -> bool {
        self.call_depth == 0
    }

    /// Old `ExecCtx::ensure_call_depth`.
    pub fn ensure_call_depth(self, cap: &super::cap::SpaceCap) -> VmrtErr {
        if self.call_depth >= cap.call_depth {
            return itr_err_code!(ItrErrCode::OutOfCallDepth);
        }
        Ok(())
    }

    /// Old `ExecCtx::enter_call`.
    pub fn enter_call(
        self,
        effect: super::callsite::EffectMode,
        cap: &super::cap::SpaceCap,
    ) -> VmrtRes<Self> {
        let next = self
            .call_depth
            .checked_add(1)
            .ok_or_else(|| super::error::ItrErr::code(ItrErrCode::OutOfCallDepth))?;
        let next = Self::new(self.entry, effect, next);
        next.ensure_call_depth(cap)?;
        Ok(next)
    }
}

/// Old `BoundIntentId`: an explicit binding slot (`None` = no bound intent).
pub type BoundIntentId = Option<usize>;
/// Old `IntentScope`: the entry base scope (`None` = no scope pushed,
/// `Some(binding)` = base binding, which itself may be unbound).
pub type IntentScope = Option<BoundIntentId>;

/// Old `FrameBindings`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FrameBindings {
    pub code_contract: Option<ContractAddress>,
    pub this_contract: Option<ContractAddress>,
    pub context_addr: Address,
    pub intent_scope: IntentScope,
    pub lib_table: Arc<[Address]>,
}

impl FrameBindings {
    /// Old `FrameBindings::root`.
    pub fn root(context_addr: Address, lib_table: Arc<[Address]>) -> Self {
        FrameBindings {
            code_contract: None,
            this_contract: None,
            context_addr,
            intent_scope: None,
            lib_table,
        }
    }

    /// Old `FrameBindings::contract`.
    pub fn contract(
        this_contract: ContractAddress,
        code_contract: ContractAddress,
        lib_table: Arc<[Address]>,
    ) -> Self {
        FrameBindings {
            context_addr: this_contract.to_addr(),
            this_contract: Some(this_contract),
            code_contract: Some(code_contract),
            intent_scope: None,
            lib_table,
        }
    }

    /// Old `FrameBindings::with_intent_scope`.
    pub fn with_intent_scope(mut self, intent_scope: IntentScope) -> Self {
        self.intent_scope = intent_scope;
        self
    }

    /// Old `FrameBindings::next_after_call`.
    pub fn next_after_call(
        &self,
        switch_context: bool,
        anchor: ContractAddress,
        code_contract: ContractAddress,
        lib_table: Arc<[Address]>,
    ) -> Self {
        if switch_context {
            Self::contract(anchor, code_contract, lib_table).with_intent_scope(self.intent_scope)
        } else {
            FrameBindings {
                code_contract: Some(code_contract),
                this_contract: self.this_contract,
                context_addr: self.context_addr,
                intent_scope: self.intent_scope,
                lib_table,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rt::callsite;
    use crate::rt::cap::SpaceCap;
    use field::Address;

    fn caddr(n: u8) -> ContractAddress {
        let mut raw = [0u8; Address::SIZE];
        raw[0] = Address::VERSION_CONTRACT;
        raw[1] = n;
        ContractAddress::from_addr(Address::from(raw)).unwrap()
    }

    /// Root/exec shapes and the call-depth gate.
    #[test]
    fn exec_ctx_depth_gate() {
        let cap = SpaceCap::new(0);
        assert_eq!(cap.call_depth, 32);
        let root = EntryKind::Main.root_exec();
        assert!(root.is_outer_entry());
        assert_eq!(root.call_depth, 0);
        assert!(root.ensure_call_depth(&cap).is_ok());
        let next = root.enter_call(callsite::EffectMode::View, &cap).unwrap();
        assert_eq!(next.call_depth, 1);
        assert!(!next.is_outer_entry());
        // The Abst root starts at depth 1 (old ExecCtx::abst).
        assert_eq!(EntryKind::Abst.root_exec().call_depth, 1);

        let deep = ExecCtx::new(EntryKind::Main, callsite::EffectMode::Edit, 32);
        assert!(deep.ensure_call_depth(&cap).is_err());
    }

    /// Bindings: root keeps no contract; contract() pins the context to the
    /// `this` contract; next_after_call switches only the asked axes.
    #[test]
    fn bindings_shapes() {
        let a = caddr(1);
        let b = caddr(2);
        let libs: Arc<[Address]> = Arc::from(vec![Address::from([0u8; 21])]);
        let root = FrameBindings::root(a.to_addr(), libs.clone());
        assert!(root.this_contract.is_none() && root.code_contract.is_none());
        assert_eq!(root.context_addr, a.to_addr());

        let bound = FrameBindings::contract(a, b, libs.clone());
        assert_eq!(bound.this_contract, Some(a));
        assert_eq!(bound.code_contract, Some(b));
        assert_eq!(bound.context_addr, a.to_addr(), "context follows this");

        // A non-switching call keeps this/context, swaps the code owner.
        let next = bound.next_after_call(false, caddr(3), caddr(4), libs);
        assert_eq!(next.this_contract, Some(a));
        assert_eq!(next.code_contract, Some(caddr(4)));
        assert_eq!(next.context_addr, a.to_addr());
        // A switching call rebinds everything to the anchor.
        let switched = bound.next_after_call(true, caddr(5), caddr(6), Arc::from([]));
        assert_eq!(switched.this_contract, Some(caddr(5)));
        assert_eq!(switched.code_contract, Some(caddr(6)));
        assert_eq!(switched.context_addr, caddr(5).to_addr());
    }
}
