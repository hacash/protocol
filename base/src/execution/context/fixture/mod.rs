use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use field::{Address, Sign};
use sys::{codes, errc, Rerr, Ret};

use crate::action::ExecFrom;
use crate::ledger::Ledger;
use crate::params::ParamTable;
use crate::state::{LayeredState, MemState, StateLayer};
use crate::tex_ledger::TexLedger;

use super::*;

mod ledger;
use ledger::fresh_ledger;
pub use ledger::TestLedger;

/// The ledger and meter can be reborrowed independently for extension tests.
pub struct TestContext {
    inner: TestLedger,
    pub gas: GasMeter,
    empty: (),
}

impl Deref for TestContext {
    type Target = TestLedger;
    fn deref(&self) -> &TestLedger {
        &self.inner
    }
}

impl DerefMut for TestContext {
    fn deref_mut(&mut self) -> &mut TestLedger {
        &mut self.inner
    }
}

impl TestContext {
    pub fn new(policy: chain_policy::ChainPolicy) -> Self {
        TestContext {
            inner: fresh_ledger(&policy),
            gas: GasMeter::new(i64::MAX),
            empty: (),
        }
    }

    pub fn split(&mut self) -> (&mut TestLedger, crate::Gas<'_>) {
        (&mut self.inner, crate::Gas::new(&mut self.gas))
    }
    pub fn session(&mut self) -> ExecSession<'_, ()> {
        ExecSession::new(&mut self.inner, &mut self.gas, &mut self.empty)
    }
    pub fn session_with<'a, E: crate::TxExtension>(
        &'a mut self,
        ext: &'a mut E,
    ) -> ExecSession<'a, E> {
        ExecSession::new(&mut self.inner, &mut self.gas, ext)
    }

    // Inherent forwards so call sites keep `ctx.gas()`
    // without importing the traits. Trait impls remain the dyn surface.
    /// Shared gas meter.
    pub fn gas(&mut self) -> &mut GasMeter {
        &mut self.gas
    }
    /// State layer.
    pub fn layer(&mut self) -> &mut dyn StateLayer {
        Ledger::layer(self)
    }
    /// Environment.
    pub fn env(&self) -> &Env {
        TxView::env(self)
    }
    /// Parameter table.
    pub fn params(&self) -> &ParamTable {
        TxView::params(self)
    }
    /// Logs so far.
    pub fn logs(&self) -> &[LogEntry] {
        TxView::logs(self)
    }
    /// Current execution origin.
    pub fn exec_from(&self) -> ExecFrom {
        TxView::exec_from(self)
    }
    /// Resolve an address reference against the tx env.
    pub fn resolve(&self, ptr: &crate::action::AddrOrPtr) -> Ret<Address> {
        TxView::resolve(self, ptr)
    }
    /// Push a state overlay.
    pub fn checkpoint(&mut self) -> u64 {
        self.inner.state.push()
    }
    /// Commit overlays down to `cp`.
    pub fn commit_to(&mut self, cp: u64) -> Rerr {
        self.inner.state.commit_to(cp)
    }
    /// Discard overlays down to `cp`.
    pub fn rollback_to(&mut self, cp: u64) -> Rerr {
        self.inner.state.discard_to(cp)
    }
    /// Emit a log.
    pub fn emit_log(&mut self, topic: &str, data: &[u8]) {
        Ledger::emit_log(self, topic, data);
    }
    /// Set the execution origin.
    pub fn set_exec_from(&mut self, f: ExecFrom) {
        Ledger::set_exec_from(self, f);
    }
    /// Toy signature check of the current tx.
    pub fn check_sign(&mut self, addr: &Address) -> Rerr {
        Ledger::check_sign(self, addr)
    }
    /// Consensus-visible signature query (default = `check_sign`).
    pub fn check_sign_data(&mut self, addr: &Address) -> Rerr {
        Ledger::check_sign_data(self, addr)
    }
    /// Standalone (bundle-style) signature verification.
    pub fn check_bundle_sign(&mut self, msg: &field::Hash, addr: &Address, sign: &Sign) -> Rerr {
        Ledger::check_bundle_sign(self, msg, addr, sign)
    }
    /// TEX side table write (Top only).
    pub fn tex_ledger_mut_top(&mut self) -> Ret<&mut TexLedger> {
        Ledger::tex_ledger_mut_top(self)
    }
}

impl TxView for TestContext {
    fn env(&self) -> &Env {
        TxView::env(&self.inner)
    }
    fn fee_purity_checked(&self) -> Ret<u64> {
        self.inner.fee_purity_checked()
    }
    fn params(&self) -> &ParamTable {
        TxView::params(&self.inner)
    }
    fn logs(&self) -> &[LogEntry] {
        TxView::logs(&self.inner)
    }
    fn exec_from(&self) -> ExecFrom {
        TxView::exec_from(&self.inner)
    }
}

impl Ledger for TestContext {
    fn sibling_messages(&self) -> Option<Vec<&[u8]>> {
        self.inner.sibling_messages()
    }
    fn sibling_blobs(&self) -> Option<Vec<&[u8]>> {
        self.inner.sibling_blobs()
    }
    fn layer(&mut self) -> &mut dyn StateLayer {
        Ledger::layer(&mut self.inner)
    }
    fn begin_ast(&mut self) -> Rerr {
        Ledger::begin_ast(&mut self.inner)
    }
    fn end_ast(&mut self, commit: bool) -> Rerr {
        Ledger::end_ast(&mut self.inner, commit)
    }
    fn emit_log(&mut self, topic: &str, data: &[u8]) {
        Ledger::emit_log(&mut self.inner, topic, data);
    }
    fn set_exec_from(&mut self, f: ExecFrom) {
        Ledger::set_exec_from(&mut self.inner, f);
    }
    fn check_sign(&mut self, addr: &Address) -> Rerr {
        Ledger::check_sign(&mut self.inner, addr)
    }
    fn tex_ledger_mut_top(&mut self) -> Ret<&mut TexLedger> {
        Ledger::tex_ledger_mut_top(&mut self.inner)
    }
}
