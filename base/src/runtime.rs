//! Action admission and hook firing (spec §8.2/§8.3, contract 4).
//!
//! [`Dispatcher::admit`] is THE shared admission entry: all three execution
//! entries (top, AST child, host call) and the macro-generated enum impls
//! call it before running an action. It runs the five §8.2 checks in order;
//! checks 1–4 reject before anything executes, check 5 is the exec-origin
//! save/set/restore around the CALLER's execute — expressed here as the
//! [`ExecFromGuard`] RAII (ported from the old scope.rs) and the
//! [`Dispatcher::with_admission`] wrapper, so the restore happens even when
//! the execute fails.
//!
//! [`Dispatcher::trigger_hooks`] fires authorize items first, then receive
//! items, strictly in order, on the top/AST paths only (the host-call path
//! skips it: the interpreter drives hooks in-machine).

#[cfg(feature = "execute")]
use field::Address;
#[cfg(feature = "execute")]
use sys::{codes, errc, Ret};

#[cfg(feature = "execute")]
use crate::action::{ActScope, ExecFrom};
#[cfg(feature = "execute")]
use crate::exec_session::ExecSession;
#[cfg(feature = "execute")]
use crate::ledger::Ledger;
#[cfg(feature = "execute")]
use crate::port::{HookSide, VmRequest};

/// RAII guard setting [`ExecFrom`] on a ledger for a scope, restoring the
/// previous value on drop (old `ExecFromGuard`). Check 5 of the admission
/// sequence: the guard is entered after checks 1–4 pass and dropped after
/// the execute, so the restore happens even when the execute returns `Err`.
#[cfg(feature = "execute")]
pub struct ExecFromGuard<'a> {
    ctx: &'a mut dyn Ledger,
    prev: ExecFrom,
}

#[cfg(feature = "execute")]
impl<'a> ExecFromGuard<'a> {
    /// Save the current origin, then set `from` (spec §8.2 check 5).
    pub fn enter(ctx: &'a mut dyn Ledger, from: ExecFrom) -> Self {
        let prev = ctx.exec_from();
        ctx.set_exec_from(from);
        ExecFromGuard { ctx, prev }
    }

    /// The guarded ledger.
    pub fn ctx(&mut self) -> &mut dyn Ledger {
        self.ctx
    }
}

#[cfg(feature = "execute")]
impl Drop for ExecFromGuard<'_> {
    fn drop(&mut self) {
        self.ctx.set_exec_from(self.prev);
    }
}

/// Run `f` with the execution origin overridden, restoring the previous
/// origin afterwards (old `with_exec_from`). Errors propagate; the restore
/// is unconditional.
#[cfg(feature = "execute")]
pub fn with_exec_from<R>(
    ctx: &mut dyn Ledger,
    from: ExecFrom,
    f: impl FnOnce(&mut dyn Ledger) -> R,
) -> R {
    let mut guard = ExecFromGuard::enter(ctx, from);
    f(guard.ctx())
}

/// Shared admission and hook firing for the three execution entries
/// (feature `execute`). Holds no state; every decision reads the action
/// metadata, the env and the concrete ledger.
pub struct Dispatcher;

#[cfg(feature = "execute")]
impl Dispatcher {
    /// Admission checks (spec §8.2, contract 4), in order:
    ///
    /// 1. Scope: `scope.allows(from)`.
    /// 2. Minimum tx type: `min_tx_type` not above the current tx type.
    /// 3. Activation flags: `required_flags` is a subset of the consensus
    ///    flags in the env.
    /// 4. Signatures: dedup `req_sign`, then `check_sign` each PRIVKEY
    ///    address; non-privkey targets are silently skipped (old
    ///    dispatcher). Address-table bounds were already resolved by the
    ///    caller (the action's `req_sign(&addrs)` errors on an
    ///    out-of-range `Ptr` before this function runs).
    /// 5. Exec origin: the caller wraps the execute in [`ExecFromGuard`] /
    ///    [`with_exec_from`] — or simply calls [`Dispatcher::with_admission`],
    ///    which runs all five checks plus the execute with unconditional
    ///    restore.
    ///
    /// Gas is NOT charged here (settlement per spec §8.4 happens after the
    /// execute returns `ActOut`).
    pub fn admit(
        ctx: &mut dyn Ledger,
        scope: ActScope,
        min_tx_type: u8,
        required_flags: u64,
        req_sign: &[Address],
        from: ExecFrom,
    ) -> Ret<()> {
        // (1) scope.
        if !scope.allows(from) {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!(
                    "action scope {:?} does not allow execution from {}",
                    scope,
                    from.name(),
                ),
            ));
        }
        // (2) minimum tx type vs the current tx.
        let tx_ty = ctx.env().tx.ty;
        if min_tx_type > tx_ty {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!(
                    "action requires tx type >= {} but current tx type is {}",
                    min_tx_type, tx_ty
                ),
            ));
        }
        // (3) activation flags subset of the consensus flags.
        let have = ctx.env().flags.0;
        if required_flags & !have != 0 {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!("action not activated (flags need {:#x} have {:#x})", required_flags, have),
            ));
        }
        // (4) signatures: dedup, privkey-only checks.
        let mut seen: Vec<Address> = Vec::with_capacity(req_sign.len());
        for adr in req_sign {
            if seen.contains(adr) {
                continue;
            }
            seen.push(*adr);
            if adr.is_privkey() {
                ctx.check_sign(adr)?;
            }
        }
        Ok(())
    }

    /// All five checks plus the execute in one call: [`Self::admit`], then
    /// the exec-origin guard around `execute`, restore on success AND on
    /// error (old dispatcher semantics). Gas settlement stays with the
    /// caller (it needs the returned `ActOut`).
    pub fn with_admission<R>(
        ctx: &mut dyn Ledger,
        scope: ActScope,
        min_tx_type: u8,
        required_flags: u64,
        req_sign: &[Address],
        from: ExecFrom,
        execute: impl FnOnce(&mut dyn Ledger) -> Ret<R>,
    ) -> Ret<R> {
        Self::admit(ctx, scope, min_tx_type, required_flags, req_sign, from)?;
        with_exec_from(ctx, from, execute)
    }

    /// Authorize hooks first, then receive hooks (spec §8.3). Top/AST path
    /// only — the host-call path must NOT call this (the interpreter drives
    /// hooks in-machine). Any failure aborts the action.
    pub fn trigger_hooks(session: &mut ExecSession<'_, '_>, out: &crate::action::ActOut) -> Ret<()> {
        for (items, side) in [
            (&out.hooks.authorize, HookSide::Authorize),
            (&out.hooks.receive, HookSide::Receive),
        ] {
            for transfer in items {
                session.vm_execute(VmRequest::Hook { transfer: transfer.clone(), side })?;
            }
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "execute"))]
mod exec_tests {
    use super::*;
    use crate::action::{
        judge_hooks, ActionConf, ActionDescribe, ActionExec, ActionWire, ActOut, AddrOrPtr,
        NestedActions, RepeatShape, TransferAsset, TransferIntent,
    };
    use crate::context::TestContext;
    use crate::port::{EntryOutcome, Vm, VmHost, VmRet, VmSnapshot};
    use crate::action::ResolvedTransfer;
    use crate::testutil::{contract, dummy_sign, privkey, scriptmh as scriptmh_addr};
    use field::Encode as _;
    use field::{Amount, Cursor, Json};
    use std::sync::{Arc, Mutex};
    use sys::Rerr;

    const KIND: u16 = 0xA100;

    fn hac(v: u64) -> TransferAsset {
        TransferAsset::Hac(Amount::zhu(v))
    }


    /// A DemoPay-shaped test action: exec resolves its declared intent via
    /// the judgment (mirrors the real DemoPay exec path).
    struct PayLike {
        intent: Option<TransferIntent>,
        req: Vec<Address>,
        flags: u64,
    }

    impl PayLike {
        fn pay(intent: TransferIntent) -> Self {
            PayLike { intent: Some(intent), req: Vec::new(), flags: 0 }
        }
    }

    /// Generate the four-trait impls for a scoped test action type (stands
    /// in for what the attribute macro produces per real action type).
    macro_rules! impl_paylike {
        ($ty:ident, $name:literal, $kind:expr, $scope:expr, $min_ty:expr) => {
            impl ActionWire for $ty {
                const NAME: &'static str = $name;
            }
            impl field::Encode for $ty {
                fn size(&self) -> usize {
                    0
                }
                fn encode_to(&self, _out: &mut Vec<u8>) {}
            }
            impl field::Decode for $ty {
                fn decode(_buf: &[u8]) -> Ret<(Self, usize)> {
                    unreachable!("test action never decodes")
                }
            }
            impl ActionConf for $ty {
                const KIND: u16 = $kind;
                const SCOPE: ActScope = $scope;
                const MIN_TX_TYPE: u8 = $min_ty;
                fn declared_intent(&self) -> Option<TransferIntent> {
                    self.intent.clone()
                }
                fn req_sign(&self, _addrs: &[Address]) -> Ret<Vec<Address>> {
                    Ok(self.req.clone())
                }
                fn required_flags(&self) -> u64 {
                    self.flags
                }
            }
            impl ActionDescribe for $ty {
                fn description(&self) -> String {
                    "test pay-like action".to_string()
                }
                fn schema(&self) -> Option<&'static field::ActionSchema> {
                    None
                }
                fn to_json(&self, _out: &mut Json) {}
                fn from_json(_json: &str, _depth: u8) -> Ret<Self> {
                    unreachable!("test action never decodes json")
                }
            }
            impl ActionExec for $ty {
                fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
                    let hooks = judge_hooks(self.intent.as_ref(), ctx)?;
                    Ok(ActOut { gas: 0, ret: Vec::new(), hooks })
                }
            }
        };
    }

    impl_paylike!(PayLike, "pay_like", KIND, ActScope::CALL, 1);

    /// TOP-scope variant (scope is a per-type const, like the real list).
    struct TopAction {
        intent: Option<TransferIntent>,
        req: Vec<Address>,
        flags: u64,
    }
    impl_paylike!(TopAction, "top_action", 0xA102, ActScope::TOP, 1);

    /// CALL_ONLY-scope variant.
    struct CallOnlyAction {
        intent: Option<TransferIntent>,
        req: Vec<Address>,
        flags: u64,
    }
    impl_paylike!(CallOnlyAction, "call_only_action", 0xA103, ActScope::CALL_ONLY, 1);

    fn top<A: ActionExec>(ctx: &mut TestContext, action: &A) -> Ret<ActOut> {
        crate::action_runtime::from_session(&mut ctx.session(), action)
    }

    /// Host-call helper: admit with `ExecFrom::Call`, execute ledger-only,
    /// NO hook triggering (the interpreter drives them in-machine).
    fn call<A: ActionExec>(ctx: &mut TestContext, action: &A) -> Ret<ActOut> {
        let req = action.req_sign(&ctx.env.tx.addrs)?;
        Dispatcher::with_admission(
            ctx,
            A::SCOPE,
            A::MIN_TX_TYPE,
            action.required_flags(),
            &req,
            ExecFrom::Call,
            |ledger| action.execute(ledger),
        )
    }

    struct RecordingVm {
        events: Arc<Mutex<Vec<String>>>,
    }

    impl Vm for RecordingVm {
        fn execute(&mut self, _host: &mut VmHost<'_>, request: VmRequest) -> Ret<EntryOutcome> {
            let VmRequest::Hook { transfer, side } = request else {
                unreachable!("expected hook request");
            };
            let marker = Some(match side { HookSide::Authorize => transfer.from, HookSide::Receive => transfer.to }.as_bytes()[1]);
            self.events.lock().unwrap().push(format!("hook {side:?} marker={marker:?}"));
            Ok(EntryOutcome { ret: VmRet::Ack, gas_used: 0 })
        }

        fn snapshot(&mut self) -> Ret<VmSnapshot> {
            Ok(VmSnapshot::new(()))
        }

        fn restore(&mut self, _snap: VmSnapshot) -> Rerr {
            Ok(())
        }

        fn rollback_cold(&mut self) -> Rerr {
            Ok(())
        }
    }

    fn intent(from: Option<Address>, to: Option<Address>, amount: u64) -> TransferIntent {
        TransferIntent {
            from: from.map(AddrOrPtr::Addr),
            to: to.map(AddrOrPtr::Addr),
            asset: hac(amount),
        }
    }

    /// Authorize runs before receive.
    #[test]
    fn dispatch_top_hook_order() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut port = RecordingVm { events: events.clone() };

        let mut ctx = TestContext::new();
        ctx.env.tx.ty = 3;
        ctx.env.tx.main = privkey(1);
        ctx.attach_vm(&mut port);

        let action = PayLike::pay(intent(Some(contract(2)), Some(contract(3)), 77));
        let out = top(&mut ctx, &action).unwrap();
        assert_eq!(out.hooks.authorize.len(), 1);
        assert_eq!(out.hooks.authorize[0].asset, hac(77));
        assert_eq!(out.hooks.receive.len(), 1);

        assert_eq!(
            *events.lock().unwrap(),
            ["hook Authorize marker=Some(2)", "hook Receive marker=Some(3)"]
        );
    }

    /// Fixed timing (SKELETON-PLAN 5.7): ledger action execute runs BEFORE
    /// any hook entry, and the execute's state writes are already visible
    /// to the hook entry.
    #[test]
    fn dispatch_ast_executes_hooks_before_extra_gas() {
        const WRITER_KIND: u16 = 0xA101;

        struct StateWriter {
            intent: TransferIntent,
            events: Arc<Mutex<Vec<String>>>,
        }
        impl ActionWire for StateWriter {
            const NAME: &'static str = "state_writer";
        }
        impl field::Encode for StateWriter {
            fn size(&self) -> usize {
                0
            }
            fn encode_to(&self, _out: &mut Vec<u8>) {}
        }
        impl field::Decode for StateWriter {
            fn decode(_buf: &[u8]) -> Ret<(Self, usize)> {
                unreachable!()
            }
        }
        impl ActionConf for StateWriter {
            const KIND: u16 = WRITER_KIND;
            const SCOPE: ActScope = ActScope::CALL;
            const MIN_TX_TYPE: u8 = 1;
            fn extra9(&self) -> bool {
                true
            }
            fn declared_intent(&self) -> Option<TransferIntent> {
                Some(self.intent.clone())
            }
        }
        impl ActionDescribe for StateWriter {
            fn description(&self) -> String {
                String::new()
            }
            fn schema(&self) -> Option<&'static field::ActionSchema> {
                None
            }
            fn to_json(&self, _out: &mut Json) {}
            fn from_json(_json: &str, _depth: u8) -> Ret<Self> {
                unreachable!()
            }
        }
        impl ActionExec for StateWriter {
            fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
                // The DemoPay shape: ledger write first, then judgment.
                assert_eq!(ctx.exec_from(), ExecFrom::Ast);
                ctx.layer().set(b"order.exec", vec![1]);
                self.events.lock().unwrap().push("exec".to_string());
                let hooks = judge_hooks(Some(&self.intent), ctx)?;
                Ok(ActOut { gas: 3, ..ActOut::with_hooks(hooks) })
            }
        }

        struct OrderPort {
            events: Arc<Mutex<Vec<String>>>,
        }
        impl Vm for OrderPort {
            fn execute(&mut self, host: &mut VmHost<'_>, request: VmRequest) -> Ret<EntryOutcome> {
                let VmRequest::Hook { transfer, side } = request else {
                    unreachable!("expected hook request");
                };
                let ledger = host.ledger_mut();
                assert_eq!(ledger.exec_from(), ExecFrom::Top);
                assert_eq!(ledger.gas().used(), 5);
                assert_eq!(ledger.layer().get(b"order.exec").unwrap(), Some(vec![1]));
                if side == HookSide::Authorize {
                    ledger.layer().set(b"authorize_ran", vec![1]);
                } else {
                    assert_eq!(ledger.layer().get(b"authorize_ran").unwrap(), Some(vec![1]));
                }
                let marker = Some(match side { HookSide::Authorize => transfer.from, HookSide::Receive => transfer.to }.as_bytes()[1]);
                self.events.lock().unwrap().push(format!("hook {side:?} marker={marker:?}"));
                Ok(EntryOutcome { ret: VmRet::Ack, gas_used: 0 })
            }

            fn snapshot(&mut self) -> Ret<VmSnapshot> {
                Ok(VmSnapshot::new(()))
            }

            fn restore(&mut self, _snap: VmSnapshot) -> Rerr {
                Ok(())
            }

            fn rollback_cold(&mut self) -> Rerr {
                Ok(())
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let mut port = OrderPort { events: events.clone() };
        let mut ctx = TestContext::new();
        ctx.env.tx.ty = 3;
        ctx.env.tx.main = privkey(1);
        ctx.attach_vm(&mut port);

        let writer = StateWriter {
            intent: intent(Some(contract(2)), Some(contract(3)), 9),
            events: events.clone(),
        };
        let mut session = ctx.session();
        let out = crate::action_runtime::select(&mut session, &[writer], 1, 1, 1, 5).unwrap();
        assert!(out.gas == 0 && out.ret.is_empty());
        assert_eq!(session.ledger_mut().gas().used(), 5 + 3 * 9);
        assert_eq!(
            *events.lock().unwrap(),
            ["exec", "hook Authorize marker=Some(2)", "hook Receive marker=Some(3)"],
        );
    }

    /// A privkey-to-privkey transfer produces no hook entries.
    #[test]
    fn dispatch_top_no_hooks_for_privkey_endpoints() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut port = RecordingVm { events: events.clone() };
        let mut ctx = TestContext::new();
        ctx.attach_vm(&mut port);

        let action = PayLike::pay(intent(Some(privkey(4)), Some(privkey(5)), 9));
        let out = top(&mut ctx, &action).unwrap();
        assert!(out.hooks.is_empty());
        assert!(events.lock().unwrap().is_empty());
    }

    /// Signature check (§8.2 check 4): with a privkey req_sign entry and no
    /// signature configured, admit fails before any execution.
    #[test]
    fn dispatch_admit_signature_gate() {
        let mut ctx = TestContext::new();
        // With no sign configured the TestLedger check_sign fails.
        let e = Dispatcher::admit(&mut ctx, ActScope::CALL, 1, 0, &[privkey(7)], ExecFrom::Top)
            .unwrap_err();
        assert!(!e.msg.is_empty(), "got {:?}", e);
        assert!(
            Dispatcher::admit(&mut ctx, ActScope::CALL, 1, 0, &[], ExecFrom::Top).is_ok(),
            "empty req_sign passes"
        );
    }

    /// Check 4 details: duplicates dedup, non-privkey targets skip the
    /// check even with no signature configured.
    #[test]
    fn dispatch_admit_req_sign_dedup_and_version_skip() {
        let mut ctx = TestContext::new(); // no sign: check_sign fails for privkey
        let dup = [privkey(7), privkey(7), contract(8), scriptmh_addr(9)];
        // The privkey addr fails first.
        assert!(Dispatcher::admit(&mut ctx, ActScope::CALL, 1, 0, &dup, ExecFrom::Top).is_err());
        // Contract + scriptmh targets are silently skipped.
        assert!(Dispatcher::admit(
            &mut ctx,
            ActScope::CALL,
            1,
            0,
            &[contract(8), scriptmh_addr(9)],
            ExecFrom::Top
        )
        .is_ok());
        // A good signature makes the privkey check pass.
        ctx.sign = Some(dummy_sign());
        assert!(Dispatcher::admit(&mut ctx, ActScope::CALL, 1, 0, &dup, ExecFrom::Top).is_ok());
    }

    /// Check order: scope failure is reported before min-tx-type, which is
    /// reported before flags, which is reported before signatures.
    #[test]
    fn dispatch_admit_check_order() {
        let mut ctx = TestContext::new();
        ctx.env.tx.ty = 1;
        ctx.env.flags = crate::upgrade::UpgradeFlags(0);
        // Wrong scope (CALL_ONLY from Top) even though tx type and flags
        // would also fail: scope must be the reported failure.
        let e = Dispatcher::admit(
            &mut ctx,
            ActScope::CALL_ONLY,
            3,
            0b11,
            &[],
            ExecFrom::Top,
        )
        .unwrap_err();
        assert!(e.msg.contains("does not allow execution from TOP"), "got {:?}", e);

        // Right scope from Call; tx type too low even though flags also
        // fail: min-tx-type must be reported next.
        let e = Dispatcher::admit(&mut ctx, ActScope::CALL_ONLY, 3, 0b11, &[], ExecFrom::Call)
            .unwrap_err();
        assert!(e.msg.contains("tx type >= 3"), "got {:?}", e);

        // Type OK now; flags missing: flags must be reported before any
        // signature work.
        ctx.env.tx.ty = 3;
        let e = Dispatcher::admit(&mut ctx, ActScope::CALL_ONLY, 3, 0b11, &[], ExecFrom::Call)
            .unwrap_err();
        assert!(e.msg.contains("not activated"), "got {:?}", e);

        // Flags satisfied: passes (no req_sign entries).
        ctx.env.flags = crate::upgrade::UpgradeFlags(0b11);
        assert!(
            Dispatcher::admit(&mut ctx, ActScope::CALL_ONLY, 3, 0b11, &[], ExecFrom::Call).is_ok()
        );
    }

    /// min_tx_type gate on the top path.
    #[test]
    fn dispatch_top_min_tx_type_gate() {
        let mut ctx = TestContext::new();
        ctx.env.tx.ty = 1;
        let e = Dispatcher::admit(&mut ctx, ActScope::CALL, 3, 0, &[], ExecFrom::Top).unwrap_err();
        assert!(e.msg.contains("tx type >= 3"), "got {:?}", e);
        ctx.env.tx.ty = 3;
        assert!(Dispatcher::admit(&mut ctx, ActScope::CALL, 3, 0, &[], ExecFrom::Top).is_ok());
    }

    /// Scope gates through the full top helper. Scope is a per-type const
    /// (like the macro-generated list), so distinct types carry distinct
    /// scopes.
    #[test]
    fn dispatch_scope_gates() {
        let mut ctx = TestContext::new();
        let call_only = CallOnlyAction { intent: None, req: Vec::new(), flags: 0 };
        assert!(top(&mut ctx, &call_only).is_err(), "CALL_ONLY never runs from TOP");
        let top_act = TopAction { intent: None, req: Vec::new(), flags: 0 };
        assert!(top(&mut ctx, &top_act).is_ok());
        // And the failing admission did not touch the origin.
        assert_eq!(ctx.exec_from(), ExecFrom::Top);
    }

    /// Call path: checks run but NO hooks are triggered (the interpreter
    /// drives them in-machine).
    #[test]
    fn dispatch_call_no_hooks() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut port = RecordingVm { events: events.clone() };
        let mut ctx = TestContext::new();
        ctx.attach_vm(&mut port);

        let action = PayLike::pay(intent(Some(privkey(1)), Some(contract(3)), 9));
        let out = call(&mut ctx, &action).unwrap();
        assert_eq!(out.hooks.receive.len(), 1, "hooks are computed but not triggered");
        assert!(events.lock().unwrap().is_empty(), "call path must not enter the port");
    }

    /// The exec-origin guard restores the previous origin even when the
    /// execute fails (old dispatcher semantics).
    #[test]
    fn exec_from_guard_restores_on_error() {
        let mut ctx = TestContext::new();
        ctx.set_exec_from(ExecFrom::Top);
        let r: Ret<()> = with_exec_from(&mut ctx, ExecFrom::Call, |_ledger| {
            Err(sys::errc(codes::LEDGER_RULE, "action failed"))
        });
        assert!(r.is_err());
        assert_eq!(ctx.exec_from(), ExecFrom::Top, "guard restored the origin on error");

        // And on success.
        let ok: Ret<()> = with_exec_from(&mut ctx, ExecFrom::Ast, |ledger| {
            assert_eq!(ledger.exec_from(), ExecFrom::Ast);
            Ok(())
        });
        ok.unwrap();
        assert_eq!(ctx.exec_from(), ExecFrom::Top);
    }

    /// with_admission composes the five checks: admit failure leaves the
    /// origin untouched; success wraps the execute in the origin.
    #[test]
    fn with_admission_wraps_execute() {
        let mut ctx = TestContext::new();
        ctx.sign = Some(dummy_sign());

        // Admit failure: execute never runs, origin unchanged.
        let mut ran = false;
        let r: Ret<()> = Dispatcher::with_admission(
            &mut ctx,
            ActScope::CALL_ONLY,
            1,
            0,
            &[],
            ExecFrom::Top,
            |_ledger| {
                ran = true;
                Ok(())
            },
        );
        assert!(r.is_err());
        assert!(!ran);
        assert_eq!(ctx.exec_from(), ExecFrom::Top);

        // Success: execute sees the origin, restore afterwards.
        let r: Ret<()> = Dispatcher::with_admission(
            &mut ctx,
            ActScope::CALL_ONLY,
            1,
            0,
            &[],
            ExecFrom::Call,
            |ledger| {
                assert_eq!(ledger.exec_from(), ExecFrom::Call);
                Ok(())
            },
        );
        r.unwrap();
        assert_eq!(ctx.exec_from(), ExecFrom::Top);
    }

    /// Intent resolution goes through the tx address table (Ptr refs).
    #[test]
    fn dispatch_resolves_ptr_endpoints() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut port = RecordingVm { events: events.clone() };
        let mut ctx = TestContext::new();
        ctx.env.tx.ty = 3;
        ctx.env.tx.main = privkey(1);
        ctx.env.tx.addrs = vec![contract(4)];
        ctx.attach_vm(&mut port);

        let tx_intent = TransferIntent {
            from: None,
            to: Some(AddrOrPtr::from_ptr(0)),
            asset: hac(11),
        };
        let action = PayLike::pay(tx_intent);
        let out = top(&mut ctx, &action).unwrap();
        let ev = events.lock().unwrap();
        assert_eq!(ev.len(), 1);
        assert!(
            ev[0] == "hook Receive marker=Some(4)",
            "Ptr(0) resolved to contract(4) and its code was looked up: {}",
            ev[0]
        );
        assert_eq!(out.hooks.receive[0].asset, hac(11));
    }

    /// judge_hooks directly: endpoint version matrix (privkey/contract).
    #[test]
    fn judge_hooks_matrix() {
        let mut ctx = TestContext::new();
        ctx.env.tx.main = privkey(1);

        let rt = |from: Address, to: Address, v: u64| ResolvedTransfer {
            from,
            to,
            asset: hac(v),
            action_kind: 0,
        };

        // privkey -> privkey: empty.
        let hl = judge_hooks(Some(&intent(Some(privkey(2)), Some(privkey(3)), 5)), &ctx).unwrap();
        assert!(hl.is_empty());

        // privkey -> contract: receive only.
        let hl = judge_hooks(Some(&intent(Some(privkey(2)), Some(contract(3)), 5)), &ctx).unwrap();
        assert!(hl.authorize.is_empty());
        assert_eq!(hl.receive, vec![rt(privkey(2), contract(3), 5)]);

        // contract -> privkey: authorize only.
        let hl = judge_hooks(Some(&intent(Some(contract(2)), Some(privkey(3)), 5)), &ctx).unwrap();
        assert_eq!(hl.authorize, vec![rt(contract(2), privkey(3), 5)]);
        assert!(hl.receive.is_empty());

        // contract -> contract: both.
        let hl = judge_hooks(Some(&intent(Some(contract(2)), Some(contract(3)), 5)), &ctx).unwrap();
        assert_eq!(hl.authorize.len(), 1);
        assert_eq!(hl.receive.len(), 1);

        // None endpoints fall back to the tx main (privkey => empty).
        let hl = judge_hooks(Some(&intent(None, None, 5)), &ctx).unwrap();
        assert!(hl.is_empty());

        // No declared intent at all: empty.
        assert!(judge_hooks(None, &ctx).unwrap().is_empty());

        // scriptmh -> privkey: authorize only (D25).
        let hl =
            judge_hooks(Some(&intent(Some(scriptmh_addr(2)), Some(privkey(3)), 5)), &ctx).unwrap();
        assert_eq!(hl.authorize, vec![rt(scriptmh_addr(2), privkey(3), 5)]);

        // scriptmh -> contract: both.
        let hl =
            judge_hooks(Some(&intent(Some(scriptmh_addr(2)), Some(contract(3)), 5)), &ctx).unwrap();
        assert_eq!(hl.authorize.len(), 1);
        assert_eq!(hl.receive.len(), 1);

        // Other assets route like HAC: the judgment reads versions only.
        let di = TransferIntent {
            from: Some(AddrOrPtr::Addr(contract(2))),
            to: Some(AddrOrPtr::Addr(privkey(3))),
            asset: TransferAsset::Diamond(
                field::DiamondNameListMax200::from(vec![
                    field::DiamondName::from(*b"WTYUIA")
                ])
                .unwrap(),
            ),
        };
        let hl = judge_hooks(Some(&di), &ctx).unwrap();
        assert_eq!(hl.authorize.len(), 1);
        assert!(hl.receive.is_empty());
    }

    /// The trait-method surface compile-probe: the §8.8 defaults on a
    /// minimal action type.
    #[test]
    fn action_conf_downcast_defaults() {
        let a = PayLike::pay(intent(None, None, 0));
        assert!(a.repeat_expand().is_none());
        assert!(a.extra_signers(&[]).unwrap().is_empty());
        assert!(a.message_bytes().is_none());
        assert!(a.blob_bytes().is_none());
        assert!(a.nested().is_none());
        assert!(!a.extra9());
        assert_eq!(a.required_flags(), 0);
        assert_eq!(<PayLike as ActionConf>::KIND, KIND);
        let shape = RepeatShape { repeats: 2, cells: 3 };
        assert_eq!(shape, RepeatShape { repeats: 2, cells: 3 });
        // NestedActions shape (generic over the action type).
        let branch: Vec<&PayLike> = vec![&a];
        let nested = NestedActions { depth_inc: 1, branches: vec![branch] };
        assert_eq!(nested.flatten().len(), 1);
        assert_eq!(nested.depth_inc, 1);
    }

    /// Cursor-based decode_in default ignores depth (behavior probe with a
    /// wire-capable probe type).
    #[test]
    fn decode_in_default_reads_value() {
        struct DepthProbe(field::Uint4);
        impl ActionWire for DepthProbe {
            const NAME: &'static str = "depth_probe";
        }
        impl field::Encode for DepthProbe {
            fn size(&self) -> usize {
                self.0.size()
            }
            fn encode_to(&self, out: &mut Vec<u8>) {
                self.0.encode_to(out);
            }
        }
        impl field::Decode for DepthProbe {
            fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
                let (v, used) = field::Uint4::decode(buf)?;
                Ok((DepthProbe(v), used))
            }
        }

        let mut buf = Vec::new();
        field::Uint4::from(7u32).encode_to(&mut buf);
        let mut cur = Cursor::new(&buf);
        // The default ignores depth (only AST containers override it).
        let v = <DepthProbe as ActionWire>::decode_in(&mut cur, 63).unwrap();
        assert_eq!(v.0.uint(), 7);
        assert_eq!(cur.remaining(), 0);
    }
}
