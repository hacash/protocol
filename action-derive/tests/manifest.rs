//! `baseline_types_from_manifest!` tests (D2): the manifest-file variant of
//! the central list. One manifest file, TWO leaf expansions in this crate —
//! the node profile (all items, fn bindings included) and the `sdk` profile
//! (fn items + CALL_ONLY items dropped, no execution impls). The mock
//! actions mirror the real leaf setup: the manifest paths resolve in the
//! test crate and the generated default paths (`::base`/`::field`/`::sys`)
//! resolve against the mock crates.
//!
//! The mock manifest lives at `tests/data/manifest_mock.list`; the macro
//! resolves it against this crate's CARGO_MANIFEST_DIR — NOT the cwd of the
//! cargo invocation — so running `cargo test` from any directory (workspace
//! root, crate dir, elsewhere) exercises the same resolution the real
//! leaves get.

use base::{ActionConf, ActionWire, ActScope};
use field::{Decode, Encode, Uint1};

// --- mock actions named by the manifest --------------------------------------

pub(crate) mod mock_actions {
    use super::*;

    /// CALL_ONLY action annotated `scope = CALL_ONLY` in the manifest: the
    /// node profile keeps it, the sdk profile DROPS it.
    #[action_derive::action(kind = 90, tx_min = 3, scope = CALL_ONLY)]
    pub struct Syscall {
        pub n: Uint1,
    }

    /// Top action annotated `scope = TOP` in the manifest: the exact-scope
    /// assertion must hold in both profiles.
    #[action_derive::action(
        kind = 91,
        tx_min = 1,
        scope = TOP,
        transfer(to = to, payload = Hac(hacash)),
        req_sign = to,
    )]
    pub struct Pay {
        pub to: base::AddrOrPtr,
        pub hacash: field::Amount,
    }

    /// Top action WITHOUT a manifest annotation: the not-CALL_ONLY assertion
    /// must hold (it does — the type is scope TOP).
    #[action_derive::action(kind = 92, tx_min = 1, scope = TOP)]
    pub struct Quiet {
        pub n: Uint1,
    }

    /// Cross-layer exec binding with a non-CALL_ONLY scope: the node profile
    /// keeps the exec binding, the sdk profile keeps the TYPE codec-only
    /// (fn items are not dropped by `sdk`; only CALL_ONLY items are).
    #[action_derive::action(kind = 94, tx_min = 2, scope = TOP_ONLY)]
    pub struct Minted {
        pub n: Uint1,
    }

    /// Cross-layer exec fn for the `fn Minted` manifest line (node profile
    /// only references it under the `execute` feature).
    #[allow(dead_code)]
    pub fn exec_minted(
        _act: &Minted,
        _ctx: &mut dyn base::Ledger,
    ) -> sys::Ret<base::ActOut> {
        Ok(base::ActOut {
            gas: 0,
            ret: Vec::new(),
            hooks: base::HookList,
        })
    }

    /// CALL_ONLY action bound through a manifest `fn` line: dropped by the
    /// `sdk` profile because its annotation is CALL_ONLY.
    #[action_derive::action(kind = 93, tx_min = 3, scope = CALL_ONLY)]
    pub struct HostOnly {
        pub n: Uint1,
    }

    /// Cross-layer exec fn for the `fn HostOnly` manifest line (node
    /// profile only references it under the `execute` feature, so the
    /// dead-code allowance covers the wire-only runs).
    #[allow(dead_code)]
    pub fn exec_host_only(
        _act: &HostOnly,
        _ctx: &mut dyn base::Ledger,
    ) -> sys::Ret<base::ActOut> {
        Ok(base::ActOut {
            gas: 0,
            ret: Vec::new(),
            hooks: base::HookList,
        })
    }
}

use mock_actions::{HostOnly, Minted, Pay, Quiet, Syscall};

// The node profile's `action` arms forward to `<T as ActionExec>` under the
// consuming crate's `execute` feature (same contract as the inline form):
// the mock types hand-write their exec impls, `HostOnly` rides its `fn`
// binding instead.
#[cfg(feature = "execute")]
impl base::ActionExec for Syscall {
    fn execute(&self, _ctx: &mut dyn base::Ledger) -> sys::Ret<base::ActOut> {
        Ok(base::ActOut { gas: 0, ret: vec![90], hooks: base::HookList })
    }
    fn execute_in(&self, session: &mut base::ExecSession<'_, '_>) -> sys::Ret<base::ActOut> {
        self.execute(session.ledger_mut())
    }
}

#[cfg(feature = "execute")]
impl base::ActionExec for Pay {
    fn execute(&self, _ctx: &mut dyn base::Ledger) -> sys::Ret<base::ActOut> {
        Ok(base::ActOut { gas: 0, ret: vec![91], hooks: base::HookList })
    }
    fn execute_in(&self, session: &mut base::ExecSession<'_, '_>) -> sys::Ret<base::ActOut> {
        self.execute(session.ledger_mut())
    }
}

#[cfg(feature = "execute")]
impl base::ActionExec for Minted {
    fn execute(&self, _ctx: &mut dyn base::Ledger) -> sys::Ret<base::ActOut> {
        Ok(base::ActOut { gas: 0, ret: vec![94], hooks: base::HookList })
    }
    fn execute_in(&self, session: &mut base::ExecSession<'_, '_>) -> sys::Ret<base::ActOut> {
        self.execute(session.ledger_mut())
    }
}

#[cfg(feature = "execute")]
impl base::ActionExec for Quiet {
    fn execute(&self, _ctx: &mut dyn base::Ledger) -> sys::Ret<base::ActOut> {
        Ok(base::ActOut { gas: 0, ret: vec![92], hooks: base::HookList })
    }
    fn execute_in(&self, session: &mut base::ExecSession<'_, '_>) -> sys::Ret<base::ActOut> {
        self.execute(session.ledger_mut())
    }
}

// --- the two leaf profiles over ONE manifest ---------------------------------

mod node_leaf {
    action_derive::baseline_types_from_manifest! {
        path: "tests/data/manifest_mock.list",
        enum: NodeAction,
    }

    // The manifest paths are verbatim crate paths: make them visible here.
    pub(crate) use crate::mock_actions;
}

mod sdk_leaf {
    action_derive::baseline_types_from_manifest! {
        path: "tests/data/manifest_mock.list",
        enum: SdkEnum,
        sdk,
    }

    pub(crate) use crate::mock_actions;
}

use node_leaf::NodeAction;
use sdk_leaf::SdkEnum;

fn pay() -> Pay {
    Pay {
        to: base::AddrOrPtr::Addr(field::Address::from_bytes([0u8; 21])),
        hacash: field::Amount::mei(100),
    }
}

// --- assertions ---------------------------------------------------------------

/// The node profile carries every manifest item: fn bindings, CALL_ONLY
/// actions, containers; kinds and names come from the types even though the
/// variants may be renamed.
#[test]
fn node_profile_lists_everything() {
    let enc = |n: Uint1| -> Vec<u8> {
        let mut out = Vec::new();
        Quiet { n }.encode_to(&mut out);
        out
    };
    let decoded = NodeAction::decode(&enc(field::Uint1(1))).unwrap().0;
    assert!(matches!(decoded, NodeAction::Quiet(_)));
    assert_eq!(NodeAction::Quiet(Quiet { n: field::Uint1(1) }).kind(), 92);
    assert_eq!(NodeAction::Quiet(Quiet { n: field::Uint1(1) }).name(), "Quiet");
    assert_eq!(NodeAction::kind(&NodeAction::Syscall(Syscall { n: field::Uint1(1) })), 90);
    assert_eq!(NodeAction::kind(&NodeAction::Minted(Minted { n: field::Uint1(1) })), 94);
    assert_eq!(NodeAction::kind(&NodeAction::HostOnly(HostOnly { n: field::Uint1(1) })), 93);
    assert_eq!(NodeAction::kind(&NodeAction::SendPay(pay())), 91);
    // Variant naming is free; the wire dispatch is by KIND.
    let mut buf = Vec::new();
    NodeAction::SendPay(pay()).encode_to(&mut buf);
    assert_eq!(buf[0], 0);
    assert_eq!(buf[1], 91);
    // Containers are generated and depth-guarded as in the inline form.
    let sel = node_leaf::AstSelect::new(1, 1, vec![NodeAction::Quiet(Quiet { n: field::Uint1(1) })])
        .unwrap();
    let mut buf = Vec::new();
    field::Encode::encode_to(&sel, &mut buf);
    assert_eq!(buf[0], 0);
    assert_eq!(buf[1], 25);
}

/// The exact-scope assertions hold for the annotated items (compile-time;
/// this test only documents the shapes).
#[test]
fn scope_annotations_match_the_types() {
    assert_eq!(<Pay as ActionConf>::SCOPE, ActScope::TOP);
    assert_eq!(<Syscall as ActionConf>::SCOPE, ActScope::CALL_ONLY);
    assert_eq!(<HostOnly as ActionConf>::SCOPE, ActScope::CALL_ONLY);
    assert_eq!(<Minted as ActionConf>::SCOPE, ActScope::TOP_ONLY);
    assert_eq!(<Quiet as ActionConf>::SCOPE, ActScope::TOP);
}

/// The sdk profile drops ONLY the CALL_ONLY items: the CALL_ONLY action and
/// the CALL_ONLY `fn` line are gone, while the non-CALL_ONLY `fn` item keeps
/// its TYPE as a codec-only variant (spec §11) plus the wallet actions.
#[test]
fn sdk_profile_drops_only_call_only() {
    // Kept: Pay (annotated TOP) and Quiet (unannotated) both decode.
    let mut buf = Vec::new();
    Quiet { n: field::Uint1(2) }.encode_to(&mut buf);
    let decoded = SdkEnum::decode(&buf).unwrap().0;
    assert!(matches!(decoded, SdkEnum::Quiet(_)));

    let mut buf = Vec::new();
    pay().encode_to(&mut buf);
    let decoded = SdkEnum::decode(&buf).unwrap().0;
    assert!(matches!(decoded, SdkEnum::SendPay(_)));

    // Kept: kind 94 (`fn Minted ... scope = TOP_ONLY`) — fn items are NOT
    // dropped; only its exec binding is absent (codec-only profile).
    let mut buf = Vec::new();
    Minted { n: field::Uint1(3) }.encode_to(&mut buf);
    let decoded = SdkEnum::decode(&buf).unwrap().0;
    assert!(matches!(decoded, SdkEnum::Minted(_)));
    assert_eq!(SdkEnum::kind(&decoded), 94);
    assert_eq!(SdkEnum::name(&decoded), "Minted");

    // Dropped: kind 90 (CALL_ONLY annotated action).
    let mut buf = Vec::new();
    Syscall { n: field::Uint1(1) }.encode_to(&mut buf);
    let e = SdkEnum::decode(&buf).unwrap_err();
    assert!(format!("{e}").contains("not on the"), "{e}");

    // Dropped: kind 93 (fn line annotated scope = CALL_ONLY).
    let mut buf = Vec::new();
    HostOnly { n: field::Uint1(1) }.encode_to(&mut buf);
    let e = SdkEnum::decode(&buf).unwrap_err();
    assert!(format!("{e}").contains("not on the"), "{e}");

    // The containers survive (SDK review trees need them).
    let sel = sdk_leaf::AstSelect::new(1, 1, vec![SdkEnum::Quiet(Quiet { n: field::Uint1(1) })]).unwrap();
    let mut buf = Vec::new();
    field::Encode::encode_to(&sel, &mut buf);
    let back = sdk_leaf::AstSelect::decode(&buf).unwrap().0;
    assert_eq!(back.actions.len(), 1);
    assert!(matches!(back.actions[0], SdkEnum::Quiet(_)));
}

/// The generated sdk enum stays codec-only: no execution entries exist on
/// its type. Asserted structurally by the compile itself (the execute-gated
/// impls are never emitted) — here we pin the readable surface.
#[test]
fn sdk_enum_surface_is_codec_only() {
    fn assert_wire<T: ActionWire>(_: &T) {}
    fn assert_conf<T: ActionConf>(_: &T) {}
    let q = SdkEnum::Quiet(Quiet { n: field::Uint1(1) });
    assert_wire(&q);
    assert_conf(&q);
    // from_json is the inherent codec entry.
    let back = SdkEnum::from_json(r#"{"kind": 92, "n": 5}"#).unwrap();
    assert!(matches!(back, SdkEnum::Quiet(_)));
}

/// Variant names may differ from type names (the mock renames the Pay
/// variant to `SendPay`, like the real manifest's fn-line shapes): the enum
/// variant is `SendPay` while the wire NAME still reads "Pay" from the
/// type's ActionConf — dispatch is by KIND, never by variant name.
#[test]
fn variants_may_differ_from_type_names() {
    let decoded = NodeAction::decode(&{
        let mut b = Vec::new();
        pay().encode_to(&mut b);
        b
    })
    .unwrap()
    .0;
    assert!(matches!(decoded, NodeAction::SendPay(_)));
    assert_eq!(NodeAction::name(&decoded), "Pay");
    // JSON dispatch matches the type's NAME, not the variant name.
    let from_json = NodeAction::from_json(r#"{"kind": 91, "to": "0x000000000000000000000000000000000000000001", "hacash": "1"}"#)
        .unwrap_or_else(|e| panic!("kind-number JSON: {e}"));
    assert!(matches!(from_json, NodeAction::SendPay(_)));
    let _hold = HostOnly { n: field::Uint1(1) };
    let _ = <HostOnly as ActionWire>::NAME;
}
