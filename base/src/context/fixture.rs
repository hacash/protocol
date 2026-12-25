use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use field::{Address, Sign};
use sys::{codes, errc, Ret, Rerr};

use crate::action::ExecFrom;
use crate::ledger::Ledger;
use crate::params::ParamTable;
use crate::port::P2shUnlock;
use crate::state::{LayeredState, MemState, StateLayer};

use super::*;

/// Ledger fields of [`TestContext`], split from the VM slot so
/// [`TestContext::session`] can borrow both.
pub struct TestLedger {
    /// Execution environment.
    pub env: Env,
    /// Fee purity supplied by the transaction fixture (u232 per billing byte).
    pub tx_fee_purity: u64,
    /// Parameter table (empty; put sections before executing).
    pub params: ParamTable,
    pub state: LayeredState,
    /// Gas meter (default: soft, unbounded; overwrite for gas tests, or
    /// swap to `GasMeter::unstarted()` for type-3 escrow shapes).
    pub gas: GasMeter,
    /// Logs.
    pub logs: Vec<LogEntry>,
    ast_log_lengths: Vec<usize>,
    /// Current execution origin.
    pub exec_from_state: ExecFrom,
    /// Signature of the tx under test (`None` = no signature; the toy
    /// `check_sign` accepts iff a record is present; `check_bundle_sign`
    /// verifies real ECDSA through the trait default).
    pub sign: Option<Sign>,
    /// Transaction-scoped P2SH witness table (never in StateLayer).
    pub p2sh_unlocks: BTreeMap<Address, P2shUnlock>,
    /// TEX side table (Top-only scratch; see
    /// [`Ledger::tex_ledger_mut_top`]).
    pub tex: TexTable,
}

impl TxView for TestLedger {
    fn env(&self) -> &Env {
        &self.env
    }
    fn fee_purity_checked(&self) -> Ret<u64> {
        Ok(self.tx_fee_purity)
    }
    fn params(&self) -> &ParamTable {
        &self.params
    }
    fn logs(&self) -> &[LogEntry] {
        &self.logs
    }
    fn exec_from(&self) -> ExecFrom {
        self.exec_from_state
    }
    fn p2sh_unlock(&self, addr: &Address) -> Ret<Option<P2shUnlock>> {
        Ok(self.p2sh_unlocks.get(addr).cloned())
    }
    fn p2sh_count(&self) -> usize {
        self.p2sh_unlocks.len()
    }
}

impl Ledger for TestLedger {
    fn layer(&mut self) -> &mut dyn StateLayer {
        &mut self.state
    }
    fn checkpoint(&mut self) -> u64 {
        self.state.push()
    }
    fn commit_to(&mut self, cp: u64) -> Rerr {
        self.state.commit_to(cp)
    }
    fn rollback_to(&mut self, cp: u64) -> Rerr {
        self.state.discard_to(cp)
    }
    fn begin_ast(&mut self) -> Rerr {
        self.state.push();
        self.ast_log_lengths.push(self.logs.len());
        Ok(())
    }
    fn end_ast(&mut self, commit: bool) -> Rerr {
        let result = if commit { self.state.commit_top() } else { self.state.discard_top() };
        if let Some(len) = self.ast_log_lengths.pop() {
            if !commit || result.is_err() {
                self.logs.truncate(len);
            }
        }
        result
    }
    fn gas(&mut self) -> &mut GasMeter {
        &mut self.gas
    }
    fn emit_log(&mut self, topic: &str, data: &[u8]) {
        self.logs.push(LogEntry { topic: topic.to_string(), data: data.to_vec() });
    }
    fn set_exec_from(&mut self, f: ExecFrom) {
        self.exec_from_state = f;
    }
    /// Toy admission check: accepted iff a signature record is configured.
    /// Real verification lives in the trait-default `check_bundle_sign`.
    fn check_sign(&mut self, _addr: &Address) -> Rerr {
        if self.sign.is_some() {
            Ok(())
        } else {
            Err(errc(codes::LEDGER_RULE, "toy signature check failed: no signature configured"))
        }
    }
    fn set_p2sh_unlock(&mut self, addr: Address, unlock: P2shUnlock) -> Rerr {
        if self.p2sh_unlocks.contains_key(&addr) {
            return Err(errc(
                codes::ALREADY_REGISTERED,
                format!("p2sh unlock already registered for {}", addr.to_readable()),
            ));
        }
        self.p2sh_unlocks.insert(addr, unlock);
        Ok(())
    }
    fn tex_ledger_mut_top(&mut self) -> Ret<&mut TexTable> {
        if self.exec_from_state != ExecFrom::Top {
            return Err(errc(
                codes::LEDGER_RULE,
                format!("tex ledger write only allowed in TOP context, got {}", self.exec_from_state),
            ));
        }
        Ok(&mut self.tex)
    }
}

/// Concrete context for tests. Fields deref to [`TestLedger`]. The vm slot
/// is private; attach it with [`TestContext::attach_vm`] and enter it with
/// [`TestContext::session`].
pub struct TestContext<'a> {
    inner: TestLedger,
    vm: crate::port::VmSlot<'a>,
}

impl<'a> Deref for TestContext<'a> {
    type Target = TestLedger;
    fn deref(&self) -> &TestLedger {
        &self.inner
    }
}

impl<'a> DerefMut for TestContext<'a> {
    fn deref_mut(&mut self) -> &mut TestLedger {
        &mut self.inner
    }
}

impl<'a> TestContext<'a> {
    pub fn new() -> Self {
        TestContext { inner: fresh_ledger(), vm: crate::port::VmSlot::empty() }
    }

    /// Attach a VM that is already initialized.
    pub fn attach_vm(&mut self, vm: &'a mut dyn crate::port::Vm) {
        self.vm = crate::port::VmSlot::borrowed(vm);
    }

    /// Borrow the ledger and VM slot together for execution.
    pub fn session(&mut self) -> ExecSession<'_, 'a> {
        ExecSession::new(&mut self.inner, &mut self.vm)
    }

    /// Run `body` with a session over this context. The session ends before
    /// the method returns, so the context can be used again.
    pub fn in_session<R>(&mut self, body: impl FnOnce(&mut ExecSession<'_, '_>) -> R) -> R {
        let mut session = self.session();
        body(&mut session)
    }

    // Inherent forwards so call sites keep `ctx.gas()`
    // without importing the traits. Trait impls remain the dyn surface.
    /// Shared gas meter.
    pub fn gas(&mut self) -> &mut GasMeter {
        Ledger::gas(self)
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
    /// Read a P2SH witness.
    pub fn p2sh_unlock(&self, addr: &Address) -> Ret<Option<P2shUnlock>> {
        TxView::p2sh_unlock(self, addr)
    }
    /// Push a state overlay.
    pub fn checkpoint(&mut self) -> u64 {
        Ledger::checkpoint(self)
    }
    /// Commit overlays down to `cp`.
    pub fn commit_to(&mut self, cp: u64) -> Rerr {
        Ledger::commit_to(self, cp)
    }
    /// Discard overlays down to `cp`.
    pub fn rollback_to(&mut self, cp: u64) -> Rerr {
        Ledger::rollback_to(self, cp)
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
    pub fn check_bundle_sign(
        &mut self,
        msg: &field::Hash,
        addr: &Address,
        sign: &Sign,
    ) -> Rerr {
        Ledger::check_bundle_sign(self, msg, addr, sign)
    }
    /// Register a P2SH witness.
    pub fn set_p2sh_unlock(&mut self, addr: Address, unlock: P2shUnlock) -> Rerr {
        Ledger::set_p2sh_unlock(self, addr, unlock)
    }
    /// TEX side table write (Top only).
    pub fn tex_ledger_mut_top(&mut self) -> Ret<&mut TexTable> {
        Ledger::tex_ledger_mut_top(self)
    }
}

impl<'a> Default for TestContext<'a> {
    fn default() -> Self {
        TestContext::new()
    }
}

impl<'a> TxView for TestContext<'a> {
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
    fn p2sh_unlock(&self, addr: &Address) -> Ret<Option<P2shUnlock>> {
        TxView::p2sh_unlock(&self.inner, addr)
    }
    fn p2sh_count(&self) -> usize {
        TxView::p2sh_count(&self.inner)
    }
    fn exec_from(&self) -> ExecFrom {
        TxView::exec_from(&self.inner)
    }
}

impl<'a> Ledger for TestContext<'a> {
    fn layer(&mut self) -> &mut dyn StateLayer {
        Ledger::layer(&mut self.inner)
    }
    fn checkpoint(&mut self) -> u64 {
        Ledger::checkpoint(&mut self.inner)
    }
    fn commit_to(&mut self, cp: u64) -> Rerr {
        Ledger::commit_to(&mut self.inner, cp)
    }
    fn rollback_to(&mut self, cp: u64) -> Rerr {
        Ledger::rollback_to(&mut self.inner, cp)
    }
    fn begin_ast(&mut self) -> Rerr {
        Ledger::begin_ast(&mut self.inner)
    }
    fn end_ast(&mut self, commit: bool) -> Rerr {
        Ledger::end_ast(&mut self.inner, commit)
    }
    fn gas(&mut self) -> &mut GasMeter {
        Ledger::gas(&mut self.inner)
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
    fn set_p2sh_unlock(&mut self, addr: Address, unlock: P2shUnlock) -> Rerr {
        Ledger::set_p2sh_unlock(&mut self.inner, addr, unlock)
    }
    fn tex_ledger_mut_top(&mut self) -> Ret<&mut TexTable> {
        Ledger::tex_ledger_mut_top(&mut self.inner)
    }
}

fn fresh_ledger() -> TestLedger {
    TestLedger {
        env: Env::default(),
        tx_fee_purity: 0,
        params: ParamTable::new(),
        state: LayeredState::new(Arc::new(MemState::new())),
        gas: GasMeter::new(i64::MAX),
        logs: Vec::new(),
        ast_log_lengths: Vec::new(),
        exec_from_state: ExecFrom::Top,
        sign: None,
        p2sh_unlocks: BTreeMap::new(),
        tex: TexTable::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{contract, dummy_sign, privkey};
    use sys::codes;

    #[test]
    fn gas_meter_exhaustion() {
        let mut g = GasMeter::new(10);
        assert_eq!(g.used(), 0);
        assert_eq!(g.remaining(), 10);
        g.charge(4).unwrap();
        assert_eq!(g.used(), 4);
        assert_eq!(g.remaining(), 6);
        let e = g.charge(7).unwrap_err();
        assert!(e.is(codes::OUT_OF_GAS), "got {:?}", e);
        assert_eq!(g.used(), 4, "rejected charge is not applied");
    }

    #[test]
    fn check_sign_toy_rule() {
        let mut ctx = TestContext::new();
        let addr = privkey(2);
        assert!(ctx.check_sign(&addr).is_err(), "no signature configured");
        ctx.sign = Some(dummy_sign());
        assert!(ctx.check_sign(&addr).is_ok(), "a configured record is accepted");
        assert!(ctx.check_sign_data(&addr).is_ok(), "check_sign_data defaults to check_sign");
        ctx.sign = None;
        assert!(ctx.check_sign_data(&addr).is_err());
    }

    /// TEX side table: Top-only write entry.
    #[test]
    fn tex_table_top_only() {
        let mut ctx = TestContext::new();
        // Default origin is Top: writable.
        ctx.tex_ledger_mut_top().unwrap().rows.push(TexRow {
            key: b"k".to_vec(),
            val: b"v".to_vec(),
        });
        assert_eq!(ctx.tex.rows.len(), 1);
        // Non-Top origins are rejected.
        for from in [ExecFrom::Ast, ExecFrom::Call] {
            ctx.set_exec_from(from);
            let e = ctx.tex_ledger_mut_top().unwrap_err();
            assert!(e.is(codes::LEDGER_RULE), "got {:?}", e);
            assert!(e.msg.contains("only allowed in TOP"), "got {}", e.msg);
        }
        ctx.set_exec_from(ExecFrom::Top);
        assert_eq!(ctx.tex_ledger_mut_top().unwrap().rows.len(), 1);
    }

    /// Real ECDSA bundle-signature roundtrip through the trait default:
    /// the derived address must match and the ECDSA must verify; a foreign
    /// address or tampered signature fails; Sync mode skips.
    #[test]
    fn check_bundle_sign_real_roundtrip() {
        use crate::testutil::account_sign;

        let mut ctx = TestContext::new();
        let msg = field::Hash::from(sys::calculate_hash(b"bundle message"));
        let (account, sign) = account_sign([7u8; 32], &msg);
        let addr = Address::from(*account.address());

        ctx.check_bundle_sign(&msg, &addr, &sign).unwrap();

        // Foreign address fails.
        let e = ctx.check_bundle_sign(&msg, &privkey(9), &sign).unwrap_err();
        assert!(e.is(codes::LEDGER_RULE), "got {:?}", e);
        assert!(e.msg.contains("signature verification failed"));

        // Tampered signature fails.
        let mut bad = sign.clone();
        let mut sig = bad.signature.into_array();
        sig[0] ^= 0xFF;
        bad.signature = field::Fixed::from(sig);
        assert!(ctx.check_bundle_sign(&msg, &addr, &bad).is_err());

        // A different message fails.
        let other_msg = field::Hash::from(sys::calculate_hash(b"other"));
        assert!(ctx.check_bundle_sign(&other_msg, &addr, &sign).is_err());

        // Sync mode skips (fast-sync trusts the chain).
        ctx.env.mode = ExecMode::Sync;
        ctx.check_bundle_sign(&other_msg, &privkey(9), &sign).unwrap();
        ctx.env.mode = ExecMode::Replay;
        assert!(ctx.check_bundle_sign(&other_msg, &addr, &sign).is_err());
    }

    /// ExecMode rides the env; defaults keep the strict path.
    #[test]
    fn env_mode_field() {
        let mut ctx = TestContext::new();
        assert_eq!(ctx.env.mode, ExecMode::Rebuild);
        ctx.env.mode = ExecMode::Sync;
        assert_eq!(ctx.env().mode, ExecMode::Sync);
    }

    #[test]
    fn context_state_and_misc() {
        let mut ctx = TestContext::new();
        ctx.env.tx.addrs.push(contract(7));
        ctx.emit_log("topic.a", &[1, 2]);
        assert_eq!(ctx.logs().len(), 1);
        assert_eq!(ctx.logs()[0].topic, "topic.a");
        assert_eq!(
            ctx.resolve(&field::AddrOrPtr::from_ptr(0)).unwrap(),
            contract(7)
        );
        let e = ctx.resolve(&field::AddrOrPtr::from_ptr(1)).unwrap_err();
        assert!(e.is(codes::NOT_FOUND), "got {:?}", e);
        assert_eq!(ctx.exec_from(), ExecFrom::Top);
        ctx.set_exec_from(ExecFrom::Call);
        assert_eq!(ctx.exec_from(), ExecFrom::Call);

        ctx.layer().set(b"k", vec![1]);
        let cp = ctx.checkpoint();
        ctx.layer().set(b"k", vec![2]);
        ctx.rollback_to(cp).unwrap();
        let v = ctx.layer().get(b"k").unwrap();
        assert_eq!(v, Some(vec![1]), "rollback restores the pre-checkpoint value");
        let _ = TxEnv::default();
    }
}
