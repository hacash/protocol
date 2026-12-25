//! `#[action(...)]` attribute-macro tests against the mock crates. The
//! invocations here use the DEFAULT crate paths (`::base`, `::field`,
//! `::sys`); the baseline test passes explicit paths, so both emission modes
//! are covered.

use base::{ActionConf, ActionDescribe, ActionWire, ActScope, TransferAsset, TransferIntent};
use field::{Address, Amount, Decode, Encode, Uint1, Uint2};

// --- actions under test ----------------------------------------------------

/// Plain transfer: bare-ident scope, field-ident req_sign, transfer intent.
#[action_derive::action(
    kind = 1,
    tx_min = 1,
    scope = CALL,
    transfer(to = to, payload = Hac(hacash)),
    req_sign = to,
)]
pub struct TransferHacTo {
    pub to: base::AddrOrPtr,
    pub hacash: Amount,
}

/// Static description, NAME override, validate hook, schema constant,
/// ctor suppressed, execution bound to local functions.
pub static EXEC_SCHEMA: field::ActionSchema = field::ActionSchema {
    name: "exec_bound",
};

#[allow(dead_code)]
fn exec_ledger_bound(a: &ExecBoundAction, ctx: &mut dyn base::Ledger) -> sys::Ret<base::ActOut> {
    ctx.log("exec_bound ledger".to_string());
    Ok(base::ActOut {
        gas: 3,
        ret: vec![a.n.0 as u8],
        hooks: base::HookList,
    })
}

#[allow(dead_code)]
fn exec_session_bound(
    a: &ExecBoundAction,
    session: &mut base::ExecSession<'_, '_>,
) -> sys::Ret<base::ActOut> {
    session.ledger_mut().log("exec_bound session".to_string());
    Ok(base::ActOut {
        gas: 4,
        ret: vec![a.n.0 as u8, 0xff],
        hooks: base::HookList,
    })
}

#[action_derive::action(
    kind = 7,
    tx_min = 2,
    scope = base::ActScope::TOP,
    name = "exec_bound",
    description = "bound execution",
    schema = EXEC_SCHEMA,
    ctor = none,
    exec(ledger = exec_ledger_bound, session = exec_session_bound),
)]
pub struct ExecBoundAction {
    pub n: Uint2,
}

/// Validate hook rejects zero payloads after wire and JSON decode.
#[allow(dead_code)]
fn reject_zero(v: &ValidateAction) -> sys::Ret<()> {
    if v.n.0 == 0 {
        Err(sys::errc(sys::codes::INVALID_FORMAT, "payload must not be zero"))
    } else {
        Ok(())
    }
}

#[action_derive::action(
    kind = 8,
    tx_min = 1,
    scope = TOP,
    validate = reject_zero,
    ctor = none,
)]
pub struct ValidateAction {
    pub n: Uint2,
}

/// Closure description and closure req_sign forms.
#[action_derive::action(
    kind = 10,
    tx_min = 1,
    scope = TOP,
    description = |this: &FieldListing| format!("custom listing {}", this.n.0),
    req_sign = |this: &FieldListing, _addrs: &[Address]| Ok(vec![this.signer]),
    extra9 = true,
)]
pub struct FieldListing {
    pub n: Uint2,
    pub extra: Uint1,
    pub signer: Address,
}

/// wire = manual: the macro emits no Encode/Decode; the author supplies them.
#[action_derive::action(kind = 9, tx_min = 1, scope = TOP, wire = manual, ctor = none)]
pub struct ManualWire {
    pub n: Uint2,
}

impl Encode for ManualWire {
    fn size(&self) -> usize {
        2 + Encode::size(&self.n)
    }
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&u16::to_be_bytes(9));
        Encode::encode_to(&self.n, out);
    }
}

impl Decode for ManualWire {
    fn decode(buf: &[u8]) -> sys::Ret<(Self, usize)> {
        let (n, used) = Uint2::decode(buf.get(2..).ok_or_else(|| sys::errc(sys::codes::INVALID_FORMAT, "truncated"))?)?;
        Ok((ManualWire { n }, used + 2))
    }
}

// --- helpers ---------------------------------------------------------------

fn addr(v: u8) -> Address {
    let mut bytes = [0u8; 21];
    bytes[0] = 1;
    bytes[20] = v;
    Address::from_bytes(bytes)
}

// --- wire: encode / decode --------------------------------------------------

#[test]
fn encode_writes_kind_prefix_then_fields() {
    let a = TransferHacTo::new(base::AddrOrPtr::Addr(addr(7)), Amount::mei(5));
    let wire = a.encode();
    assert_eq!(a.size(), wire.len());
    assert_eq!(wire.len(), 2 + 21 + 8);
    // u16 BE kind prefix (1) comes first.
    assert_eq!(&wire[..2], &[0u8, 1]);
    // to (21) then hacash (8).
    assert_eq!(&wire[2], &1);
    assert_eq!(&wire[23..31], &5u64.to_be_bytes());
}

#[test]
fn decode_roundtrips_and_reports_consumed_length() {
    let a = TransferHacTo::new(base::AddrOrPtr::Addr(addr(7)), Amount::mei(5));
    let wire = a.encode();
    let (back, used) = TransferHacTo::decode(&wire).unwrap();
    assert_eq!(back.to, base::AddrOrPtr::Addr(addr(7)));
    assert_eq!(back.hacash, Amount::mei(5));
    assert_eq!(used, wire.len());
}

#[test]
fn decode_tolerates_trailing_bytes_but_rejects_mismatched_kind() {
    let a = TransferHacTo::new(base::AddrOrPtr::Addr(addr(1)), Amount::mei(1));
    let mut wire = a.encode();
    wire.extend_from_slice(&[0xde, 0xad]);
    let (_, used) = TransferHacTo::decode(&wire).unwrap();
    assert_eq!(used, wire.len() - 2);

    wire[1] = 2; // wrong kind, same shape
    let err = TransferHacTo::decode(&wire).unwrap_err();
    assert!(!err.is_revert());
    assert!(err.msg.contains("kind mismatch"), "{}", err.msg);

    wire[1] = 1;
    wire.truncate(wire.len() - 3); // body truncated
    assert!(TransferHacTo::decode(&wire).is_err());
}

#[test]
fn decode_in_ignores_depth_and_validates_kind() {
    let a = TransferHacTo::new(base::AddrOrPtr::Addr(addr(3)), Amount::mei(2));
    let wire = a.encode();
    for depth in [0u8, 1, 63, 200] {
        let mut cur = field::Reader::new(&wire);
        let back = <TransferHacTo as ActionWire>::decode_in(&mut cur, depth).unwrap();
        assert_eq!(back.hacash, Amount::mei(2));
        assert_eq!(cur.used(), wire.len());
    }
    let mut wrong = wire.clone();
    wrong[1] = 0x63;
    let mut cur = field::Reader::new(&wrong);
    assert!(<TransferHacTo as ActionWire>::decode_in(&mut cur, 0).is_err());
}

#[test]
fn manual_wire_uses_author_codecs_but_keeps_decode_in() {
    let m = ManualWire { n: Uint2(0x0909) };
    let wire = m.encode();
    assert_eq!(&wire[..2], &[0, 9]);
    let (back, used) = ManualWire::decode(&wire).unwrap();
    assert_eq!(back.n, Uint2(0x0909));
    assert_eq!(used, 4);
    let mut cur = field::Reader::new(&wire);
    let back = <ManualWire as ActionWire>::decode_in(&mut cur, 0).unwrap();
    assert_eq!(back.n, Uint2(0x0909));
}

// --- consts and constructors ------------------------------------------------

#[test]
fn inherent_consts_mirror_trait_consts() {
    assert_eq!(TransferHacTo::KIND, 1);
    assert_eq!(TransferHacTo::NAME, "TransferHacTo");
    assert_eq!(TransferHacTo::SCOPE, ActScope::CALL);
    assert_eq!(TransferHacTo::MIN_TX_TYPE, 1);
    assert_eq!(<TransferHacTo as ActionConf>::KIND, TransferHacTo::KIND);
    assert_eq!(<TransferHacTo as ActionWire>::NAME, "TransferHacTo");
    assert_eq!(<ExecBoundAction as ActionWire>::NAME, "exec_bound");
    assert_eq!(ExecBoundAction::SCOPE, ActScope::TOP);
    assert_eq!(ExecBoundAction::MIN_TX_TYPE, 2);
}

#[test]
fn defaults_for_undecorated_conf_items() {
    // No `extra9`, no `req_sign`, no `transfer` on ValidateAction.
    let v = ValidateAction { n: Uint2(1) };
    assert!(!v.extra9());
    assert_eq!(<ValidateAction as ActionConf>::required_flags(&v), 0);
    assert_eq!(
        <ValidateAction as ActionConf>::declared_intent(&v),
        None,
        "default declared_intent is None"
    );
    let addrs = vec![addr(1), addr(2)];
    assert_eq!(
        <ValidateAction as ActionConf>::req_sign(&v, &addrs).unwrap(),
        Vec::<Address>::new(),
        "default req_sign is empty"
    );
}

#[test]
fn ctor_new_builds_fields_in_order() {
    let a = TransferHacTo::new(base::AddrOrPtr::Addr(addr(9)), Amount::mei(42));
    assert_eq!(a.to, base::AddrOrPtr::Addr(addr(9)));
    assert_eq!(a.hacash, Amount::mei(42));
}

// --- declared intent ---------------------------------------------------------

#[test]
fn transfer_generates_declared_intent() {
    let a = TransferHacTo::new(base::AddrOrPtr::Addr(addr(6)), Amount::mei(3));
    let intent = <TransferHacTo as ActionConf>::declared_intent(&a)
        .expect("transfer attr generates an intent");
    assert_eq!(intent.from, None, "absent from = main account");
    assert_eq!(intent.to, Some(base::AddrOrPtr::Addr(addr(6))));
    assert_eq!(intent.asset, TransferAsset::Hac(Amount::mei(3)));
}

// --- description -------------------------------------------------------------

#[test]
fn description_default_lists_fields() {
    let a = TransferHacTo::new(base::AddrOrPtr::Addr(addr(1)), Amount::mei(1));
    let d = <TransferHacTo as ActionDescribe>::description(&a);
    assert!(d.contains("TransferHacTo"), "{d}");
    assert!(d.contains("kind 1"), "{d}");
    assert!(d.contains("to, hacash"), "{d}");
}

#[test]
fn description_static_and_closure_forms() {
    let b = ExecBoundAction { n: Uint2(5) };
    assert_eq!(
        <ExecBoundAction as ActionDescribe>::description(&b),
        "bound execution"
    );
    let f = FieldListing {
        n: Uint2(11),
        extra: Uint1(0),
        signer: addr(1),
    };
    assert_eq!(
        <FieldListing as ActionDescribe>::description(&f),
        "custom listing 11"
    );
}

#[test]
fn schema_defaults_to_none_and_attr_overrides() {
    let v = ValidateAction { n: Uint2(2) };
    assert!(<ValidateAction as ActionDescribe>::schema(&v).is_none());
    let b = ExecBoundAction { n: Uint2(1) };
    let schema = <ExecBoundAction as ActionDescribe>::schema(&b).expect("schema attr");
    assert_eq!(schema.name, "exec_bound");
    assert_eq!(schema.name, "exec_bound");
}

// --- req_sign / extra9 -------------------------------------------------------

#[test]
fn req_sign_field_ident_and_closure_forms() {
    let a = TransferHacTo::new(base::AddrOrPtr::Addr(addr(4)), Amount::mei(1));
    let need = <TransferHacTo as ActionConf>::req_sign(&a, &[]).unwrap();
    assert_eq!(need, vec![addr(4)]);

    let f = FieldListing {
        n: Uint2(1),
        extra: Uint1(0),
        signer: addr(8),
    };
    let need = <FieldListing as ActionConf>::req_sign(&f, &[]).unwrap();
    assert_eq!(need, vec![addr(8)]);
    assert!(f.extra9(), "literal extra9 = true");
    assert!(!a.extra9());
}

// --- validate hook -----------------------------------------------------------

#[test]
fn validate_runs_after_wire_decode() {
    let ok = ValidateAction { n: Uint2(5) };
    assert!(ValidateAction::decode(&ok.encode()).is_ok());
    let bad = ValidateAction { n: Uint2(0) };
    let err = ValidateAction::decode(&bad.encode()).unwrap_err();
    assert!(err.msg.contains("must not be zero"), "{}", err.msg);
}

// --- JSON (spec 10) ----------------------------------------------------------

#[test]
fn to_json_writes_kind_number_first_then_fields_in_order() {
    let a = TransferHacTo::new(base::AddrOrPtr::Addr(addr(2)), Amount::mei(7));
    let mut out = base::Json::new();
    <TransferHacTo as ActionDescribe>::to_json(&a, &mut out);
    let json = out.into_string();
    assert!(
        json.starts_with("{\"kind\":1,\"to\":\"0x"),
        "kind first, then declaration order: {json}"
    );
    assert!(json.ends_with(",\"hacash\":\"7\"}"), "{json}");
}

#[test]
fn json_roundtrip_restores_the_same_action() {
    let a = TransferHacTo::new(base::AddrOrPtr::Addr(addr(2)), Amount::mei(7));
    let mut out = base::Json::new();
    <TransferHacTo as ActionDescribe>::to_json(&a, &mut out);
    let json = out.into_string();
    let back = <TransferHacTo as ActionDescribe>::from_json(&json, 0).unwrap();
    assert_eq!(back.encode(), a.encode());
}

#[test]
fn json_kind_accepts_number_and_name_quoted_or_unquoted() {
    // addr(1) = version byte 01, 19 zero bytes, then 0001.
    let body = r#""to":"0x010000000000000000000000000000000000000001","hacash":"1""#;
    for kind in [
        format!(r#"{{"kind":1,{body}}}"#),
        format!(r#"{{"kind":"1",{body}}}"#),
        format!(r#"{{"kind":"TransferHacTo",{body}}}"#),
        format!(r#"{{"kind":TransferHacTo,{body}}}"#),
    ] {
        let back = <TransferHacTo as ActionDescribe>::from_json(&kind, 0)
            .unwrap_or_else(|e| panic!("{kind}: {e}"));
        assert_eq!(back.to, base::AddrOrPtr::Addr(addr(1)));
        assert_eq!(back.hacash, Amount::mei(1));
    }
    // Mismatched forms are rejected.
    for kind in [
        format!(r#"{{"kind":2,{body}}}"#),
        format!(r#"{{"kind":"ValidateAction",{body}}}"#),
        format!(r#"{{"kind":garbage,{body}}}"#),
    ] {
        assert!(
            <TransferHacTo as ActionDescribe>::from_json(&kind, 0).is_err(),
            "{kind} must not decode"
        );
    }
}

#[test]
fn json_unknown_fields_are_skipped() {
    let json = r#"{"kind":1,"to":"0x000000000000000000000000000000000000000001","hacash":"1","bogus":{"x":1},"note":"y"}"#;
    let back = <TransferHacTo as ActionDescribe>::from_json(json, 0).unwrap();
    assert_eq!(back.hacash, Amount::mei(1));
}

#[test]
fn json_missing_and_duplicate_fields_are_rejected() {
    let missing = r#"{"kind":1,"to":"0x000000000000000000000000000000000000000001"}"#;
    let err = <TransferHacTo as ActionDescribe>::from_json(missing, 0).unwrap_err();
    assert!(err.msg.contains("missing required field hacash"), "{}", err.msg);

    let miss_kind = r#"{"to":"0x000000000000000000000000000000000000000001","hacash":"1"}"#;
    let err = <TransferHacTo as ActionDescribe>::from_json(miss_kind, 0).unwrap_err();
    assert!(err.msg.contains("missing required field kind"), "{}", err.msg);

    let dup = r#"{"kind":1,"kind":1,"to":"0x000000000000000000000000000000000000000001","hacash":"1"}"#;
    let err = <TransferHacTo as ActionDescribe>::from_json(dup, 0).unwrap_err();
    assert!(err.msg.contains("duplicated"), "{}", err.msg);

    // A misspelled field is skipped, so the real one is missing: still caught.
    let typo = r#"{"kind":1,"t0":"0x000000000000000000000000000000000000000001","hacash":"1"}"#;
    assert!(<TransferHacTo as ActionDescribe>::from_json(typo, 0).is_err());
}

#[test]
fn json_validate_hook_runs() {
    let json = r#"{"kind":8,"n":0}"#;
    let err = <ValidateAction as ActionDescribe>::from_json(json, 0).unwrap_err();
    assert!(err.msg.contains("must not be zero"), "{}", err.msg);
}

#[test]
fn exec_bound_dispatches_through_the_generated_impl() {
    #[cfg(feature = "execute")]
    {
        let mut ledger = TestLedger::default();
        let a = ExecBoundAction { n: Uint2(6) };
        let out = <ExecBoundAction as base::ActionExec>::execute(&a, &mut ledger).unwrap();
        assert_eq!(out.gas, 3);
        assert_eq!(out.ret, vec![6]);
        assert_eq!(ledger.log, vec!["exec_bound ledger"]);
    }
    #[cfg(not(feature = "execute"))]
    {
        // Reference the types so the file compiles without the feature.
        let _ = TestLedger::default;
    }
}

// --- mock ledger -------------------------------------------------------------

/// Minimal ledger standing in for `dyn base::Ledger` in these tests.
#[derive(Default)]
pub struct TestLedger {
    pub log: Vec<String>,
    pub gas: base::GasMeter,
    pub from: base::ExecFrom,
    env: base::Env,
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
        Ok(())
    }
    fn begin_ast(&mut self) -> sys::Rerr {
        Ok(())
    }
    fn end_ast(&mut self, _commit: bool) -> sys::Rerr {
        Ok(())
    }
    fn log(&mut self, entry: String) {
        self.log.push(entry);
    }
}

/// Compile-time assertion that the attribute generated a full `ActionConf`.
const _: () = {
    const fn assert_conf<T: base::ActionConf>() {}
    let _ = assert_conf::<TransferHacTo>;
    let _ = assert_conf::<ExecBoundAction>;
    let _ = assert_conf::<ValidateAction>;
    let _ = assert_conf::<FieldListing>;
    let _ = assert_conf::<ManualWire>;
};

/// And an `ActionDescribe` bound, plus `Ret`/intent shapes.
const _: () = {
    const fn assert_describe<T: base::ActionDescribe>() {}
    let _ = assert_describe::<TransferHacTo>;
    fn intent_is_option(_i: Option<TransferIntent>) {}
    let _ = intent_is_option;
};
