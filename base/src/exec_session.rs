//! The transaction execution session borrows the ledger and VM slot.
//! VM callbacks borrow the ledger through `VmHost`. AST children use the
//! same slot and checkpoint its volatile state.

use sys::{Ret, Rerr};

use crate::ledger::Ledger;
use crate::port::{EntryOutcome, VmHost, VmMark, VmRequest, VmSlot};

/// Object-safe sibling-content adapter (contract 5): envfunc actions read
/// the message/blob bytes of the OTHER actions in the same transaction
/// through this trait instead of downcasting to concrete types (spec
/// §8.8). The protocol exec flow attaches one impl, generic over the leaf
/// action enum, per transaction.
pub trait SiblingActions: Send + Sync {
    /// Bytes of every sibling `Message` action, in tx order.
    fn messages(&self) -> Vec<&[u8]>;
    /// Bytes of every sibling `Blob` action, in tx order.
    fn blobs(&self) -> Vec<&[u8]>;
}

/// Ledger plus the transaction's VM slot.
pub struct ExecSession<'s, 'p> {
    ledger: &'s mut dyn Ledger,
    vm: &'s mut VmSlot<'p>,
    siblings: Option<&'s dyn SiblingActions>,
}

impl<'s, 'p> ExecSession<'s, 'p> {
    pub fn new(ledger: &'s mut dyn Ledger, vm: &'s mut VmSlot<'p>) -> Self {
        Self { ledger, vm, siblings: None }
    }

    /// Shared borrow of the ledger.
    pub fn ledger(&self) -> &dyn Ledger {
        self.ledger
    }

    /// Mutable ledger for action execution.
    pub fn ledger_mut(&mut self) -> &mut dyn Ledger {
        self.ledger
    }

    /// Attach the sibling-content adapter (exec flow, before running the
    /// action list). `None` detaches.
    pub fn set_siblings(&mut self, siblings: Option<&'s dyn SiblingActions>) {
        self.siblings = siblings;
    }

    /// The attached sibling adapter, if any. envfunc actions read message/
    /// blob content here.
    pub fn siblings(&self) -> Option<&'s dyn SiblingActions> {
        self.siblings
    }

    /// Execute a typed request in the transaction's VM, starting it on
    /// the first entry.
    pub fn vm_execute(&mut self, request: VmRequest) -> Ret<EntryOutcome> {
        let ty = self.ledger.env().tx.ty;
        if ty < crate::types::TX_TYPE_3 {
            return Err(sys::errf!(
                "current transaction type {} too low for vm entry, requires at least {}",
                ty,
                crate::types::TX_TYPE_3
            ));
        }
        let vm = self.vm.get_or_create(self.ledger)?;
        vm.execute(&mut VmHost::new(self.ledger), request)
    }

    /// State child only: spawn an AST chunk, run `f`, commit on `Ok` and
    /// discard on `Err`. Does not touch the VM or the gas rebate counter.
    fn with_ast<T>(&mut self, f: impl FnOnce(&mut Self) -> Ret<T>) -> Ret<T> {
        self.ledger.begin_ast()?;
        let result = f(self);
        let commit = result.is_ok();
        if let Err(end) = self.ledger.end_ast(commit) {
            return match result {
                Ok(_) => Err(end),
                Err(e) => Err(e.merge_upgrade(end)),
            };
        }
        result
    }

    /// Discard a failed child ledger. A revert also restores the gas
    /// rebate and volatile VM state. Charged gas and warm VM data survive.
    pub fn run_ast<T>(&mut self, f: impl FnOnce(&mut Self) -> Ret<T>) -> Ret<T> {
        let gas_snap = self.ledger.gas().rebated_checkpoint();
        let vm_mark = match self.vm.active() {
            Some(vm) => VmMark::Warm(vm.snapshot()?),
            None => VmMark::Cold,
        };
        match self.with_ast(f) {
            Err(err) if err.is_revert() => {
                let rollback = match (vm_mark, self.vm.active()) {
                    (VmMark::Cold, None) => Ok(()),
                    (VmMark::Cold, Some(vm)) => vm.rollback_cold(),
                    (VmMark::Warm(snap), Some(vm)) => vm.restore(snap),
                    (VmMark::Warm(_), None) => {
                        Err(sys::Error::fault("vm disappeared during AST snapshot/recover"))
                    }
                };
                self.ledger.gas().restore_rebated(gas_snap);
                Err(match rollback {
                    Ok(()) => err,
                    Err(error) => err.merge_upgrade(error),
                })
            }
            result => result,
        }
    }

    /// Drain deferred callbacks in the active VM. A cold slot stays cold.
    pub fn vm_drain_deferred(&mut self) -> Rerr {
        match self.vm.active() {
            Some(vm) => vm.drain_deferred(&mut VmHost::new(self.ledger)),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action::ExecFrom;
    use crate::context::TestContext;
    use crate::contract_vm::ContractMainCallLeg;
    use crate::port::{Vm, VmFactory, VmRet, VmSnapshot};
    use crate::tx_view::TxView;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use vmwire::rt::Value;

    #[derive(Default)]
    struct ProbeVm {
        warm_calls: u64,
        volatile_calls: u64,
    }

    impl Vm for ProbeVm {
        fn execute(&mut self, host: &mut VmHost<'_>, request: VmRequest) -> Ret<EntryOutcome> {
            assert!(matches!(request, VmRequest::Main(_)));
            let ledger = host.ledger_mut();
            assert_eq!(ledger.exec_from(), ExecFrom::Top);
            ledger.emit_log("host-path", &[1]);
            ledger.gas().charge(10)?;
            ledger.gas().rebate(2)?;
            self.warm_calls += 1;
            self.volatile_calls += 1;
            Ok(EntryOutcome {
                ret: VmRet::Values(vec![
                    Value::U64(self.warm_calls),
                    Value::U64(self.volatile_calls),
                ]),
                gas_used: 10,
            })
        }

        fn snapshot(&mut self) -> Ret<VmSnapshot> {
            Ok(VmSnapshot::new(self.volatile_calls))
        }

        fn restore(&mut self, snap: VmSnapshot) -> Rerr {
            self.volatile_calls = snap.downcast()?;
            Ok(())
        }

        fn rollback_cold(&mut self) -> Rerr {
            self.volatile_calls = 0;
            Ok(())
        }
    }

    #[derive(Default)]
    struct ProbeFactory(AtomicUsize);

    impl VmFactory for ProbeFactory {
        fn create(&self, _view: &dyn TxView) -> Ret<Box<dyn Vm>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(Box::<ProbeVm>::default())
        }
    }

    fn call(session: &mut ExecSession<'_, '_>) -> Ret<VmRet> {
        session.vm_execute(VmRequest::Main(ContractMainCallLeg {
            codeconf: 0,
            codes: Vec::new(),
        })).map(|out| out.ret)
    }

    /// Static sibling list used by the adapter tests.
    struct StaticSiblings {
        messages: Vec<Vec<u8>>,
        blobs: Vec<Vec<u8>>,
    }

    impl SiblingActions for StaticSiblings {
        fn messages(&self) -> Vec<&[u8]> {
            self.messages.iter().map(|m| m.as_slice()).collect()
        }
        fn blobs(&self) -> Vec<&[u8]> {
            self.blobs.iter().map(|b| b.as_slice()).collect()
        }
    }

    #[test]
    fn ast_reverts_restore_cold_and_warm_vm_state() {
        let factory = ProbeFactory::default();
        let mut slot = VmSlot::lazy(&factory);
        let mut ctx = TestContext::new();
        ctx.env.tx.ty = 3;
        let mut session = ExecSession::new(&mut ctx, &mut slot);

        session.run_ast(|_| Ok(())).unwrap();
        session.vm_drain_deferred().unwrap();
        assert_eq!(factory.0.load(Ordering::Relaxed), 0);

        let failed: Rerr = session.run_ast(|s| {
            assert_eq!(call(s)?, VmRet::Values(vec![Value::U64(1), Value::U64(1)]));
            Err(sys::Error::revert("cold child"))
        });
        assert!(failed.unwrap_err().is_revert());
        assert!(session.ledger().logs().is_empty());
        assert_eq!(session.ledger_mut().gas().used(), 10);
        assert_eq!(session.ledger_mut().gas().rebated(), 0);
        assert_eq!(call(&mut session).unwrap(), VmRet::Values(vec![Value::U64(2), Value::U64(1)]));

        let failed: Rerr = session.run_ast(|s| {
            assert_eq!(call(s)?, VmRet::Values(vec![Value::U64(3), Value::U64(2)]));
            Err(sys::Error::revert("warm child"))
        });
        assert!(failed.unwrap_err().is_revert());
        assert_eq!(session.ledger().logs().len(), 1);
        assert_eq!(session.ledger_mut().gas().used(), 30);
        assert_eq!(session.ledger_mut().gas().rebated(), 2);
        assert_eq!(call(&mut session).unwrap(), VmRet::Values(vec![Value::U64(4), Value::U64(2)]));
        assert_eq!(factory.0.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn ast_fault_discards_child_ledger_and_keeps_vm_state() {
        let mut vm = ProbeVm::default();
        let mut ctx = TestContext::new();
        ctx.env.tx.ty = 3;
        ctx.attach_vm(&mut vm);
        let mut session = ctx.session();
        let failed: Rerr = session.run_ast(|s| {
            call(s)?;
            s.ledger_mut().layer().set(b"child", vec![1]);
            Err(sys::Error::fault("child fault"))
        });
        assert_eq!(failed.unwrap_err().msg, "child fault");
        assert!(session.ledger().logs().is_empty());
        assert!(session.ledger_mut().layer().get(b"child").unwrap().is_none());
        assert_eq!(session.ledger_mut().gas().used(), 10);
        assert_eq!(session.ledger_mut().gas().rebated(), 2);
        assert_eq!(call(&mut session).unwrap(), VmRet::Values(vec![Value::U64(2), Value::U64(2)]));
    }

    #[test]
    fn entry_checks_transaction_type_before_starting_vm() {
        let factory = ProbeFactory::default();
        let mut slot = VmSlot::lazy(&factory);
        let mut ctx = TestContext::new();
        ctx.env.tx.ty = 2;
        let mut session = ExecSession::new(&mut ctx, &mut slot);
        assert_eq!(
            call(&mut session).unwrap_err().msg,
            "current transaction type 2 too low for vm entry, requires at least 3"
        );
        assert_eq!(factory.0.load(Ordering::Relaxed), 0);
    }

    /// Sibling adapter: set/replace/detach, and an envfunc-shaped reader
    /// consuming message/blob content through the session.
    #[test]
    fn sibling_actions_adapter() {
        let mut ctx = TestContext::new();
        let sib = StaticSiblings {
            messages: vec![b"hello".to_vec(), b"world".to_vec()],
            blobs: vec![vec![1, 2, 3]],
        };
        let mut session = ctx.session();
        assert!(session.siblings().is_none(), "no adapter by default");
        session.set_siblings(Some(&sib as &dyn SiblingActions));

        // envfunc shape: read sibling content through the object-safe trait.
        fn read_like_envfunc(session: &ExecSession<'_, '_>) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
            match session.siblings() {
                Some(s) => (
                    s.messages().iter().map(|m| m.to_vec()).collect(),
                    s.blobs().iter().map(|b| b.to_vec()).collect(),
                ),
                None => (Vec::new(), Vec::new()),
            }
        }
        let (msgs, blobs) = read_like_envfunc(&session);
        assert_eq!(msgs, vec![b"hello".to_vec(), b"world".to_vec()]);
        assert_eq!(blobs, vec![vec![1, 2, 3]]);

        // Detach.
        session.set_siblings(None);
        assert!(session.siblings().is_none());
        let (msgs, blobs) = read_like_envfunc(&session);
        assert!(msgs.is_empty() && blobs.is_empty());
    }

    /// run_ast seam: a revert discards the child state and restores the
    /// gas rebate counter; charged gas and warm state stay.
    #[test]
    fn run_ast_revert_restores_rebates_and_child_state() {
        let mut ctx = TestContext::new();
        ctx.gas = crate::tx_view::GasMeter::new(1000);
        ctx.layer().set(b"parent", vec![0]);
        ctx.gas().charge(10).unwrap();
        ctx.gas().rebate(4).unwrap();

        let mut session = ctx.session();
        let r: Ret<()> = session.run_ast(|ses| {
            ses.ledger_mut().gas().charge(20).unwrap();
            ses.ledger_mut().gas().rebate(2).unwrap();
            ses.ledger_mut().layer().set(b"child", vec![1]);
            Err(sys::Error::revert("child revert"))
        });
        assert!(r.unwrap_err().is_revert());

        // Rebate counter restored to the checkpoint (4); used stays charged.
        assert_eq!(session.ledger_mut().gas().rebated(), 4);
        assert_eq!(session.ledger_mut().gas().used(), 30);
        // Child state discarded, parent value intact.
        assert_eq!(session.ledger_mut().layer().get(b"child").unwrap(), None);
        assert_eq!(session.ledger_mut().layer().get(b"parent").unwrap(), Some(vec![0]));

        // A successful child commits.
        let r: Ret<u8> = session.run_ast(|ses| {
            ses.ledger_mut().layer().set(b"child", vec![7]);
            Ok(7)
        });
        assert_eq!(r.unwrap(), 7);
        assert_eq!(session.ledger_mut().layer().get(b"child").unwrap(), Some(vec![7]));
    }
}
