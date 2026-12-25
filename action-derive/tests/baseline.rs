//! `baseline_types!` list-macro tests: enum generation, kind dispatch, the
//! depth-64 AST guards, JSON roundtrips and (feature `execute`) the admitted
//! execution entries with the container semantics ported from the old
//! `protocol/src/exec/action/ast.rs`. This file passes EXPLICIT crate paths
//! (`base: base, field: field, sys: sys`) so the path-emission branch is
//! covered; `tests/actions.rs` covers the `::base` defaults.

use base::{ActionConf, ActionDescribe, ActionWire, ActScope};
#[cfg(feature = "execute")]
use base::ActionExec;
use field::{Address, Amount, Decode, Encode, Uint1, Uint2};

// --- actions for the central list ------------------------------------------

/// Top-level transfer (type-owned execution).
#[action_derive::action(
    kind = 1,
    tx_min = 1,
    scope = TOP,
    transfer(to = to, payload = Hac(hacash)),
    req_sign = to,
)]
pub struct Pay {
    pub to: base::AddrOrPtr,
    pub hacash: Amount,
}

/// AST child used by the container tests: `mode` 1 = ok, 2 = revert; `extra`
/// 1 = extra9 (gas x9 settlement), 0 = none.
#[action_derive::action(
    kind = 2,
    tx_min = 3,
    scope = CALL,
    extra9 = |this: &AstChild| this.extra.0 == 1,
)]
pub struct AstChild {
    pub mode: Uint1,
    pub extra: Uint1,
}

#[cfg(feature = "execute")]
impl ActionExec for AstChild {
    fn execute(&self, ctx: &mut dyn base::Ledger) -> sys::Ret<base::ActOut> {
        ctx.log(format!(
            "ast_child mode={} from={}",
            self.mode.0,
            ctx.exec_from().name()
        ));
        if self.mode.0 == 2 {
            return Err(sys::Error::new(sys::ErrorKind::Revert, "child revert"));
        }
        Ok(base::ActOut {
            gas: self.size() as u32,
            ret: vec![self.mode.0],
            hooks: base::HookList,
        })
    }
    fn execute_in(&self, session: &mut base::ExecSession<'_, '_>) -> sys::Ret<base::ActOut> {
        self.execute(session.ledger_mut())
    }
}

/// Cross-layer fn binding (host-call style; scope CALL so it may appear at
/// top level too).
#[action_derive::action(kind = 3, tx_min = 1, scope = CALL)]
pub struct HostFn {
    pub n: Uint2,
}

/// CALL_ONLY fn binding: only the host path may run it, and the `fn` entry
/// leaves admission to the bound function (pinned task contract).
#[action_derive::action(kind = 4, tx_min = 1, scope = CALL_ONLY)]
pub struct Guarded {
    pub n: Uint2,
}

#[cfg_attr(not(feature = "execute"), allow(dead_code))]
mod exec {
    use super::{Guarded, HostFn};

    pub fn host_fn_exec(
        a: &HostFn,
        ctx: &mut dyn base::Ledger,
    ) -> sys::Ret<base::ActOut> {
        ctx.log(format!("host_fn:{}", a.n.0));
        Ok(base::ActOut {
            gas: 0,
            ret: vec![a.n.0 as u8],
            hooks: base::HookList,
        })
    }

    pub fn guarded_exec(
        a: &Guarded,
        ctx: &mut dyn base::Ledger,
    ) -> sys::Ret<base::ActOut> {
        ctx.log(format!("guarded:{}", a.n.0));
        Ok(base::ActOut::none())
    }
}

#[cfg(feature = "execute")]
impl ActionExec for Pay {
    fn execute(&self, ctx: &mut dyn base::Ledger) -> sys::Ret<base::ActOut> {
        ctx.log(format!("pay from={}", ctx.exec_from().name()));
        Ok(base::ActOut {
            gas: 2,
            ret: vec![1],
            hooks: base::HookList,
        })
    }
    fn execute_in(&self, session: &mut base::ExecSession<'_, '_>) -> sys::Ret<base::ActOut> {
        self.execute(session.ledger_mut())
    }
}

// --- the central list ------------------------------------------------------

action_derive::baseline_types! {
    base: base,
    field: field,
    sys: sys,
    enum: Action,
    items: {
        action Pay,
        action AstChild,
        fn HostFn: exec::host_fn_exec,
        fn Guarded: exec::guarded_exec,
        ast AstSelect,
        ast AstIf,
    },
}

// --- helpers ----------------------------------------------------------------

fn addr(v: u8) -> Address {
    let mut bytes = [0u8; 21];
    bytes[20] = v;
    // Version 0 = privkey-style for the sign-check paths.
    Address::from_bytes(bytes)
}

fn pay() -> Pay {
    Pay::new(base::AddrOrPtr::Addr(addr(9)), Amount::mei(4))
}

#[cfg(feature = "execute")]
fn child(mode: u8, extra: u8) -> Action {
    Action::AstChild(AstChild::new(Uint1(mode), Uint1(extra)))
}

fn select(min: u8, max: u8, children: Vec<Action>) -> Action {
    Action::AstSelect(AstSelect::new(min, max, children).unwrap())
}

/// `n` nested AstSelects; the innermost one is empty.
fn nested_selects(n: usize) -> Action {
    let mut cur: Option<Action> = None;
    for _ in 0..n {
        let children = cur.map(|c| vec![c]).unwrap_or_default();
        cur = Some(select(0, u8::min(1, children.len() as u8), children));
    }
    cur.unwrap()
}

fn nested_json(n: usize) -> String {
    let mut json = String::from(r#"{"kind":25,"exe_min":0,"exe_max":0,"actions":[]}"#);
    for _ in 1..n {
        json = format!(r#"{{"kind":25,"exe_min":1,"exe_max":1,"actions":[{json}]}}"#);
    }
    json
}

// --- enum shape and dispatch -------------------------------------------------

#[test]
fn enum_has_one_variant_per_item() {
    let pay = pay();
    let wrapped = Action::Pay(pay);
    assert_eq!(wrapped.kind(), 1);
    assert_eq!(wrapped.name(), "Pay");
    assert_eq!(wrapped.scope(), ActScope::TOP);
    assert_eq!(wrapped.min_tx_type(), 1);
    let child = Action::AstChild(AstChild::new(Uint1(1), Uint1(0)));
    assert_eq!(child.kind(), 2);
    assert_eq!(child.scope(), ActScope::CALL);
    assert_eq!(child.min_tx_type(), 3);
    assert_eq!(Action::HostFn(HostFn { n: Uint2(3) }).kind(), 3);
    assert_eq!(Action::Guarded(Guarded { n: Uint2(4) }).kind(), 4);
    assert_eq!(Action::Guarded(Guarded { n: Uint2(4) }).scope(), ActScope::CALL_ONLY);
}

#[test]
fn enum_consts_are_fail_closed_placeholders() {
    // The enum dispatches per instance; the trait consts exist only to
    // satisfy the bound and are documented as placeholders.
    assert_eq!(<Action as ActionConf>::KIND, 0);
    assert_eq!(<Action as ActionConf>::MIN_TX_TYPE, u8::MAX);
    assert_eq!(<Action as ActionConf>::SCOPE, ActScope::CALL_ONLY);
    assert_eq!(<Action as ActionWire>::NAME, "Action");
}

#[test]
fn encode_forwards_and_keeps_the_kind_prefix() {
    let action = Action::Pay(pay());
    let wire = action.encode();
    assert_eq!(action.size(), wire.len());
    assert_eq!(&wire[..2], &[0, 1]);
    let (back, used) = Action::decode(&wire).unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(back.kind(), 1);
}

#[test]
fn decode_rejects_unlisted_kinds_with_invalid_format() {
    // kind 99 with a well-formed transfer body.
    let mut wire = pay().encode();
    wire[1] = 99;
    let err = Action::decode(&wire).unwrap_err();
    assert!(!err.is_revert());
    assert!(err.msg.contains("not on the Action list"), "{}", err.msg);
    let mut cur = field::Reader::new(&wire);
    let err = <Action as ActionWire>::decode_in(&mut cur, 0).unwrap_err();
    assert!(err.msg.contains("not on the Action list"), "{}", err.msg);
    assert_eq!(cur.used(), 0, "dispatch peeks; nothing consumed on failure");

    // Truncated kind prefix.
    let err = Action::decode(&[0u8]).unwrap_err();
    assert!(err.msg.contains("truncated"), "{}", err.msg);
}

#[test]
fn decode_in_dispatches_to_the_arm_codec() {
    let wire = Action::Pay(pay()).encode();
    let mut cur = field::Reader::new(&wire);
    let back = <Action as ActionWire>::decode_in(&mut cur, 7).unwrap();
    assert_eq!(back.kind(), 1);
    assert_eq!(cur.used(), wire.len());
}

// --- container wire (spec 4.3) ----------------------------------------------

#[test]
fn ast_select_wire_layout_matches_the_old_format() {
    // kind(2) || exe_min || exe_max || Uint1 count || children (kind-prefixed).
    let inner = Action::Pay(pay());
    let ast = select(1, 2, vec![inner]);
    let wire = ast.encode();
    assert_eq!(&wire[..2], &[0, 25]);
    assert_eq!(wire[2], 1);
    assert_eq!(wire[3], 2);
    assert_eq!(wire[4], 1);
    assert_eq!(&wire[5..7], &[0, 1], "child carries its own kind prefix");
    assert_eq!(wire.len(), 5 + pay().encode().len());
    let (back, used) = Action::decode(&wire).unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(back.encode(), wire);

    let mut truncated = wire;
    truncated[4] = u8::MAX;
    assert!(Action::decode(&truncated).is_err());
}

#[test]
fn ast_if_wire_layout_is_kind_then_three_selects() {
    let empty = || AstSelect::new(0, 0, vec![]).unwrap();
    let cond = AstSelect::new(1, 1, vec![Action::Pay(pay())]).unwrap();
    let ast = Action::AstIf(AstIf::new(cond, empty(), empty()));
    let wire = ast.encode();
    assert_eq!(&wire[..2], &[0, 26]);
    assert_eq!(wire[2], 0, "cond select kind BE high byte");
    assert_eq!(wire[3], 25);
    let (back, used) = Action::decode(&wire).unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(back.encode(), wire);
}

#[test]
fn ast_wire_depth_64_accepted_and_65_rejected() {
    let at_cap = nested_selects(64).encode();
    let (back, used) = Action::decode(&at_cap).unwrap();
    assert_eq!(used, at_cap.len());
    assert_eq!(back.encode(), at_cap);

    let over_cap = nested_selects(65).encode();
    let err = Action::decode(&over_cap).unwrap_err();
    assert!(!err.is_revert());
    assert!(err.msg.contains("nesting exceeds 64"), "{}", err.msg);
}

#[test]
fn ast_if_occupies_two_depth_levels() {
    // 62 selects + an inner AstIf: the If sits at depth 62, its selects at 63
    // (both fine), so the payload is accepted.
    let mut inner = Some(Action::AstIf(AstIf::new(
        AstSelect::new(0, 0, vec![]).unwrap(),
        AstSelect::new(0, 0, vec![]).unwrap(),
        AstSelect::new(0, 0, vec![]).unwrap(),
    )));
    for _ in 0..62 {
        let children = inner.map(|c| vec![c]).unwrap_or_default();
        inner = Some(select(0, 1, children));
    }
    let ok = inner.unwrap().encode();
    assert!(Action::decode(&ok).is_ok());

    // One more select: the If's selects land at depth 64 and are rejected.
    let mut inner = Some(Action::AstIf(AstIf::new(
        AstSelect::new(0, 0, vec![]).unwrap(),
        AstSelect::new(0, 0, vec![]).unwrap(),
        AstSelect::new(0, 0, vec![]).unwrap(),
    )));
    for _ in 0..63 {
        let children = inner.map(|c| vec![c]).unwrap_or_default();
        inner = Some(select(0, 1, children));
    }
    let bad = inner.unwrap().encode();
    let err = Action::decode(&bad).unwrap_err();
    assert!(err.msg.contains("nesting exceeds 64"), "{}", err.msg);
}

#[test]
fn ast_select_rejects_bad_count_and_short_body() {
    // count byte promises 9 children, none follow.
    let wire = [0, 25, 0, 1, 9];
    assert!(Action::decode(&wire).is_err());
    // Empty container decodes fine.
    let empty = select(0, 0, vec![]).encode();
    let (_, used) = Action::decode(&empty).unwrap();
    assert_eq!(used, 5);
}

// --- enum JSON (spec 10) ------------------------------------------------------

#[test]
fn enum_json_roundtrips_nested_children() {
    let ast = select(1, 2, vec![Action::Pay(pay())]);
    let mut out = base::Json::new();
    <Action as ActionDescribe>::to_json(&ast, &mut out);
    let json = out.into_string();
    assert!(json.starts_with("{\"kind\":25,\"exe_min\":"), "{json}");
    assert!(json.contains("\"kind\":1,\"to\":\""), "children are full objects: {json}");
    let back = Action::from_json(&json).unwrap();
    assert_eq!(back.encode(), ast.encode());
}

#[test]
fn enum_json_accepts_number_and_name_kinds() {
    let body = r#""exe_min":1,"exe_max":1,"actions":[]"#;
    for kind in [
        format!(r#"{{"kind":25,{body}}}"#),
        format!(r#"{{"kind":"25",{body}}}"#),
        format!(r#"{{"kind":"AstSelect",{body}}}"#),
        format!(r#"{{"kind":AstSelect,{body}}}"#),
    ] {
        let back = Action::from_json(&kind).unwrap_or_else(|e| panic!("{kind}: {e}"));
        assert_eq!(back.kind(), 25);
    }
    assert!(Action::from_json(&format!(r#"{{"kind":24,{body}}}"#)).is_err());
    assert!(Action::from_json(&format!(r#"{{"kind":"AstIf",{body}}}"#)).is_err());
}

#[test]
fn enum_json_depth_is_bounded() {
    // The engine caps bracket nesting at 128 (two per AST level), so
    // well-formed inputs top out around 64 anyway; the depth guard is the
    // backstop. 60 levels roundtrip; deep garbage is rejected.
    let json = nested_json(60);
    let back = Action::from_json(&json).unwrap();
    assert_eq!(back.kind(), 25);
    // Past the engine cap the input is rejected outright.
    assert!(Action::from_json(&nested_json(200)).is_err());
}

#[test]
fn enum_json_requires_known_field_and_rejects_missing() {
    let missing = r#"{"kind":25,"exe_min":1,"actions":[]}"#;
    let err = Action::from_json(missing).unwrap_err();
    assert!(err.msg.contains("missing required field exe_max"), "{}", err.msg);
    let unknown = r#"{"kind":25,"exe_min":1,"exe_max":1,"actions":[],"junk":1}"#;
    assert!(Action::from_json(unknown).is_ok(), "unknown fields are skipped");
}

#[test]
fn ast_if_json_roundtrips() {
    let empty = || AstSelect::new(0, 0, vec![]).unwrap();
    let cond = AstSelect::new(1, 1, vec![Action::Pay(pay())]).unwrap();
    let ast = Action::AstIf(AstIf::new(cond, empty(), empty()));
    let mut out = base::Json::new();
    <Action as ActionDescribe>::to_json(&ast, &mut out);
    let json = out.into_string();
    assert!(json.contains("\"cond\":{\"kind\":25"), "{json}");
    let back = Action::from_json(&json).unwrap();
    assert_eq!(back.encode(), ast.encode());
}

// --- nested() ------------------------------------------------------------------

#[test]
fn nested_returns_some_only_for_containers() {
    let sel = select(1, 1, vec![Action::Pay(pay())]);
    let nested = <Action as ActionConf>::nested(&sel).expect("AstSelect reports branches");
    assert_eq!(nested.depth_inc, 1);
    assert_eq!(nested.branches.len(), 1);
    assert_eq!(nested.flatten().len(), 1);

    let empty = || AstSelect::new(0, 0, vec![]).unwrap();
    let cond = AstSelect::new(1, 1, vec![Action::Pay(pay())]).unwrap();
    let ast_if = Action::AstIf(AstIf::new(cond, empty(), empty()));
    let nested = <Action as ActionConf>::nested(&ast_if).expect("AstIf reports branches");
    assert_eq!(nested.depth_inc, 2);
    assert_eq!(nested.branches.len(), 3);
    assert_eq!(nested.flatten().len(), 1, "only cond carries a child");

    let pay = Action::Pay(pay());
    assert!(<Action as ActionConf>::nested(&pay).is_none());
}

// --- req_sign recursion through containers --------------------------------------

#[test]
fn req_sign_recurses_into_ast_children() {
    let sel = select(1, 1, vec![Action::Pay(pay()), Action::AstChild(AstChild::new(Uint1(1), Uint1(0)))]);
    let need = <Action as ActionConf>::req_sign(&sel, &[]).unwrap();
    assert_eq!(need, vec![addr(9)], "leaf req_sign collected through the container");
    let empty_if = Action::AstIf(AstIf::new(
        AstSelect::new(0, 0, vec![]).unwrap(),
        AstSelect::new(0, 0, vec![Action::Pay(pay())]).unwrap(),
        AstSelect::new(0, 0, vec![]).unwrap(),
    ));
    let need = <Action as ActionConf>::req_sign(&empty_if, &[]).unwrap();
    assert_eq!(need, vec![addr(9)]);
}

// --- execution (feature execute) -------------------------------------------------

#[cfg(feature = "execute")]
mod exec_tests {
    use super::*;

    /// Default tx type 3: AST containers only appear in type 3 transactions.
    pub struct TestLedger {
        pub log: Vec<String>,
        pub gas: base::GasMeter,
        pub from: base::ExecFrom,
        pub sign_ok: bool,
        pub chunks_opened: usize,
        pub chunks_committed: usize,
        env: base::Env,
    }

    impl TestLedger {
        fn with_tx_type(mut self, ty: u8) -> Self {
            self.env.tx.ty = ty;
            self
        }
    }

    impl Default for TestLedger {
        fn default() -> Self {
            TestLedger {
                log: Vec::new(),
                gas: base::GasMeter::default(),
                from: base::ExecFrom::Top,
                sign_ok: false,
                chunks_opened: 0,
                chunks_committed: 0,
                env: base::Env {
                    height: 0,
                    flags: base::UpgradeFlags(0),
                    // Default tx type 3: AST containers only appear in
                    // type 3 transactions.
                    tx: base::TxEnv { ty: 3, ..base::TxEnv::default() },
                    ..base::Env::default()
                },
            }
        }
    }

    impl base::TxView for TestLedger {
        fn env(&self) -> &base::Env {
            &self.env
        }
        fn exec_params(&self) -> base::ExecParams {
            base::ExecParams {
                ast_snapshot_try_gas: 5,
                tx_actions_max: 8,
            }
        }
        fn exec_from(&self) -> base::ExecFrom {
            self.from
        }
    }

    impl base::Ledger for TestLedger {
        fn gas(&mut self) -> &mut base::GasMeter {
            &mut self.gas
        }
        fn set_exec_from(&mut self, f: base::ExecFrom) {
            self.from = f;
        }
        fn check_sign(&mut self, _addr: &Address) -> sys::Rerr {
            if self.sign_ok {
                Ok(())
            } else {
                Err(sys::errc(sys::codes::INVALID_FORMAT, "signature missing"))
            }
        }
        fn begin_ast(&mut self) -> sys::Rerr {
            self.chunks_opened += 1;
            Ok(())
        }
        fn end_ast(&mut self, commit: bool) -> sys::Rerr {
            if commit {
                self.chunks_committed += 1;
            }
            Ok(())
        }
        fn log(&mut self, entry: String) {
            self.log.push(entry);
        }
    }

    fn with_session<T>(ledger: &mut TestLedger, f: impl FnOnce(&mut base::ExecSession<'_, '_>) -> T) -> T {
        let mut vm = base::VmSlot::empty();
        let mut session = base::ExecSession::new(ledger, &mut vm);
        f(&mut session)
    }

    #[test]
    fn execute_in_admits_then_runs_top_level() {
        let mut ledger = TestLedger::default();
        ledger.sign_ok = true;
        let action = Action::Pay(pay());
        let out = with_session(&mut ledger, |s| action.execute_in(s)).unwrap();
        assert_eq!(out.ret, vec![1]);
        assert_eq!(ledger.log, vec!["pay from=TOP"]);
        assert_eq!(ledger.from, base::ExecFrom::Top, "exec source restored");
        assert_eq!(ledger.gas.charged, 0, "no gas charged by the entry itself");
    }

    #[test]
    fn execute_in_rejects_on_scope_and_min_tx_type() {
        // Guarded is CALL_ONLY: no top-level admission.
        let mut ledger = TestLedger::default();
        let action = Action::Guarded(Guarded { n: Uint2(1) });
        let err = with_session(&mut ledger, |s| action.execute_in(s)).unwrap_err();
        assert!(err.msg.contains("scope does not allow TOP"), "{}", err.msg);
        assert_eq!(ledger.log.len(), 0, "nothing executed");

        // AstChild requires tx type >= 3.
        let mut ledger = TestLedger::default().with_tx_type(2);
        let action = child(1, 0);
        let err = with_session(&mut ledger, |s| action.execute_in(s)).unwrap_err();
        assert!(err.msg.contains("requires tx type >= 3"), "{}", err.msg);
    }

    #[test]
    fn execute_in_checks_signatures_of_required_addrs() {
        let mut ledger = TestLedger::default();
        ledger.sign_ok = false;
        let action = Action::Pay(pay());
        let err = with_session(&mut ledger, |s| action.execute_in(s)).unwrap_err();
        assert!(err.msg.contains("signature missing"), "{}", err.msg);

        let mut ledger = TestLedger::default();
        ledger.sign_ok = true;
        let action = Action::Pay(pay());
        assert!(with_session(&mut ledger, |s| action.execute_in(s)).is_ok());
    }

    #[test]
    fn execute_ledger_runs_action_and_fn_arms() {
        let mut ledger = TestLedger::default();
        ledger.sign_ok = true;
        let action = Action::AstChild(AstChild::new(Uint1(1), Uint1(0)));
        let out = action.execute_ledger(&mut ledger).unwrap();
        assert_eq!(out.gas, 0, "no extra9: host path returns 0 gas");
        assert_eq!(ledger.log, vec!["ast_child mode=1 from=CALL"]);

        // fn arm: the host fn runs without the enum-level admission.
        let guarded = Action::Guarded(Guarded { n: Uint2(6) });
        let out = guarded.execute_ledger(&mut ledger).unwrap();
        assert_eq!(out.ret, Vec::<u8>::new());
        assert_eq!(
            ledger.log,
            vec!["ast_child mode=1 from=CALL", "guarded:6"],
            "CALL_ONLY fn arm ran: admission is the bound fn's job"
        );

        // extra9 host settlement: gas x9 rides back in ActOut.
        let extra = Action::AstChild(AstChild::new(Uint1(1), Uint1(1)));
        let out = extra.execute_ledger(&mut ledger).unwrap();
        assert_eq!(out.gas, 4 * 9, "extra9 = gas x 9 for the interpreter");
    }

    #[test]
    fn execute_ledger_rejects_ast_arms() {
        let mut ledger = TestLedger::default();
        let action = select(0, 0, vec![]);
        let err = action.execute_ledger(&mut ledger).unwrap_err();
        assert!(err.msg.contains("ExecSession"), "{}", err.msg);
    }

    #[test]
    fn run_ast_admits_children_with_the_ast_origin() {
        let mut ledger = TestLedger::default();
        let action = child(1, 0);
        let out = with_session(&mut ledger, |s| action.run_ast(s)).unwrap();
        assert_eq!(out.ret, vec![1]);
        assert!(ledger.log[0].contains("from=AST"), "{}", ledger.log[0]);
        assert_eq!(ledger.chunks_opened, 0, "the enum entry opens no chunk itself");
        assert_eq!(ledger.gas.charged, 0, "extra9 = false: no settlement");
    }

    #[test]
    fn run_ast_settles_extra9_gas() {
        let mut ledger = TestLedger::default();
        let action = child(1, 1);
        with_session(&mut ledger, |s| action.run_ast(s)).unwrap();
        assert_eq!(ledger.gas.charged, 4 * 9);
    }

    #[test]
    fn run_ast_rejects_actions_that_cannot_be_ast_children() {
        let mut ledger = TestLedger::default();
        let action = Action::Pay(pay());
        let err = with_session(&mut ledger, |s| action.run_ast(s)).unwrap_err();
        assert!(err.msg.contains("scope does not allow AST"), "{}", err.msg);
    }

    #[test]
    fn ast_select_tries_children_in_order_and_skips_reverts() {
        let mut ledger = TestLedger::default();
        let ast = select(2, 2, vec![child(1, 0), child(2, 0), child(1, 0)]);
        let out = with_session(&mut ledger, |s| ast.execute_in(s)).unwrap();
        assert_eq!(out.gas, 0, "containers return gas 0");
        assert_eq!(out.ret, vec![1], "last successful child's ret");
        assert_eq!(ledger.log.len(), 3, "reverted child skipped, all tried");
        assert_eq!(
            ledger.gas.charged,
            3 * 5,
            "snapshot gas charged for every attempted child"
        );
        assert_eq!(ledger.chunks_opened, 3);
        assert_eq!(ledger.chunks_committed, 2, "revert discards its chunk");
    }

    #[test]
    fn ast_select_stops_at_exe_max_and_reverts_below_exe_min() {
        let mut ledger = TestLedger::default();
        let ast = select(1, 1, vec![child(1, 0), child(1, 0), child(1, 0)]);
        let out = with_session(&mut ledger, |s| ast.execute_in(s)).unwrap();
        assert_eq!(out.ret, vec![1]);
        assert_eq!(ledger.log.len(), 1, "stopped after exe_max successes");
        assert_eq!(ledger.gas.charged, 5);

        let mut ledger = TestLedger::default();
        let ast = select(2, 2, vec![child(2, 0), child(2, 0)]);
        let err = with_session(&mut ledger, |s| ast.execute_in(s)).unwrap_err();
        assert!(err.is_revert(), "below exe_min reverts: {}", err.msg);
        assert_eq!(ledger.chunks_committed, 0);
    }

    #[test]
    fn ast_select_fails_the_tx_on_fault_children() {
        // Only reverts are skipped: a child whose admission faults (Pay is
        // TOP-scope, not an AST child) fails the whole select. sign_ok is
        // needed because the select's req_sign already collects the child's
        // signer (AST signature collection, like the old registry flow).
        let mut ledger = TestLedger::default();
        ledger.sign_ok = true;
        let ast = select(1, 1, vec![Action::Pay(pay())]);
        let err = with_session(&mut ledger, |s| ast.execute_in(s)).unwrap_err();
        assert!(!err.is_revert(), "{}", err.msg);
        assert!(err.msg.contains("scope does not allow AST"), "{}", err.msg);
    }

    #[test]
    fn ast_select_validates_min_max_and_actions_cap() {
        let mut ledger = TestLedger::default();
        let bad_min = select(5, 1, vec![]);
        let err = with_session(&mut ledger, |s| bad_min.execute_in(s)).unwrap_err();
        assert!(err.msg.contains("max cannot be less than min"), "{}", err.msg);

        let bad_max = select(1, 3, vec![child(1, 0)]);
        let err = with_session(&mut ledger, |s| bad_max.execute_in(s)).unwrap_err();
        assert!(err.msg.contains("max cannot exceed list num"), "{}", err.msg);

        let mut over = Vec::new();
        for _ in 0..9 {
            over.push(child(1, 0));
        }
        let too_many = select(1, 9, over);
        let err = with_session(&mut ledger, |s| too_many.execute_in(s)).unwrap_err();
        assert!(err.msg.contains("cannot exceed 8"), "{}", err.msg);
    }

    #[test]
    fn ast_if_runs_the_condition_and_the_taken_branch() {
        let mut ledger = TestLedger::default();
        let cond = AstSelect::new(1, 1, vec![child(1, 0)]).unwrap();
        let ast = Action::AstIf(AstIf::new(
            cond,
            AstSelect::new(1, 1, vec![child(1, 0)]).unwrap(),
            AstSelect::new(0, 0, vec![]).unwrap(),
        ));
        let out = with_session(&mut ledger, |s| ast.execute_in(s)).unwrap();
        assert_eq!(out.gas, 0);
        assert_eq!(
            ledger.log,
            vec!["ast_child mode=1 from=AST", "ast_child mode=1 from=AST"],
            "cond ok -> br_if ran"
        );

        let mut ledger = TestLedger::default();
        let cond = AstSelect::new(1, 1, vec![child(2, 0)]).unwrap();
        let ast = Action::AstIf(AstIf::new(
            cond,
            AstSelect::new(1, 1, vec![child(1, 0)]).unwrap(),
            AstSelect::new(1, 1, vec![child(1, 0)]).unwrap(),
        ));
        let out = with_session(&mut ledger, |s| ast.execute_in(s)).unwrap();
        assert_eq!(out.ret, vec![1], "cond reverted -> br_else ran");
        assert_eq!(ledger.log.len(), 2);
    }

    #[test]
    fn containers_charge_snapshot_gas_per_child_run() {
        let mut ledger = TestLedger::default();
        // AstIf: cond child (snap) + branch child (snap) = 2 charges.
        let cond = AstSelect::new(1, 1, vec![child(1, 0)]).unwrap();
        let ast = Action::AstIf(AstIf::new(
            cond,
            AstSelect::new(1, 1, vec![child(1, 0)]).unwrap(),
            AstSelect::new(0, 0, vec![]).unwrap(),
        ));
        with_session(&mut ledger, |s| ast.execute_in(s)).unwrap();
        // Four charges: the wrapper before the cond select, the cond select
        // before its child, the wrapper before br_if, and br_if before its
        // child. Each parent charges for each child it runs.
        assert_eq!(ledger.gas.charged, 4 * 5);
    }
}

/// Compile-time assertions for the generated trait coverage.
const _: () = {
    const fn assert_wire<T: base::ActionWire>() {}
    let _ = assert_wire::<Action>;
    let _ = assert_wire::<AstSelect>;
    let _ = assert_wire::<AstIf>;
    const fn assert_describe<T: base::ActionDescribe>() {}
    let _ = assert_describe::<Action>;
    let _ = assert_describe::<AstSelect>;
    let _ = assert_describe::<AstIf>;
    let _ = assert_describe::<Pay>;
    let _ = assert_describe::<HostFn>;
    let _ = assert_describe::<Guarded>;
    #[cfg(feature = "execute")]
    const fn assert_exec<T: base::ActionExec>() {}
    #[cfg(feature = "execute")]
    let _ = assert_exec::<Action>;
    #[cfg(feature = "execute")]
    let _ = assert_exec::<AstSelect>;
    #[cfg(feature = "execute")]
    let _ = assert_exec::<AstIf>;
};
