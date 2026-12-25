#![cfg(feature = "execute")]
//! Integration tests over the REAL protocol action set assembled through
//! `protocol::compose_actions!`, driving the transaction flow (`protocol::exec`)
//! end-to-end on `base::TestContext`.
//!
//! Coverage: the enum-level per-instance accessors (spec §4.2 trait
//! overrides), topology precheck
//! rules, the AST container semantics through the enum, the type-3
//! escrow/settle/refund gas round-trip with a real TEX bundle (real
//! `sys::Account` bundle signature), the RequiredSigners deterministic
//! type-3 signer set, the sibling syscalls (happy + error + the host-path
//! refusal), transfer execution and the prelude credit.
//!


use base::action::ActionConf;
use base::action::ActionExec as _;
use base::context::TestContext;
use base::exec_session::SiblingActions;
use base::runtime::Dispatcher;
use base::tx_view::GasMeter;
use base::types::{StandardTx, TxBuilder, TxProtocol as _, TxSign as _};
use field::{
    AddrOrPtr, Address, Amount, BytesW1, BytesW2, Decode as _, Encode as _, Fold64, Hash, ListW1,
    Uint1, Uint2,
};
use sys::Rerr;

use protocol::action_sets::{Ast, EnvFuncs, Guards, Tex, Transfers};
use protocol::contract::{ContractDeploy, ContractMainCall};

use protocol::envfunc::{
    EnvHeight, TxBlob, TxBlobNum, TxBlobSize, TxMessage, TxMessageNum, TxMessageSingle,
};
use protocol::guard::{Blob, Message, RequiredSigners};
use protocol::prelude::PreludeNoAction;
use protocol::tex::{TexCell, TexCellExecute, TexCellRepeat};
use protocol::transfer::{TransferHacFrom, TransferHacTo};

protocol::compose_actions! {
    groups: [Transfers, Guards, Tex, EnvFuncs, Ast],
    exec_params: protocol::exec::exec_params,
    enum: Action,
    bindings: ActionBinding,
    items: {
        action Extra9Probe,
        action ContractDeploy,
        action ContractMainCall,
    },
}

#[test]
fn shared_transfers_and_chain_actions_form_one_enum() {
    let kinds: Vec<u16> = Action::BINDINGS
        .iter()
        .map(|binding| binding.kind)
        .collect();
    assert_eq!(
        &kinds[..13],
        &[1, 5, 6, 7, 8, 10, 11, 12, 13, 14, 17, 18, 19],
    );
    assert_eq!(
        &kinds[13..19],
        &[0x0401, 0x0402, 0x0411, 0x0412, 0x0413, 0x0414],
    );

    let extra = Action::Extra9Probe(Extra9Probe::new(Uint1::from(7)));
    let encoded = extra.encode();
    let (decoded, used) = Action::decode(&encoded).unwrap();
    assert_eq!(used, encoded.len());
    assert!(matches!(decoded, Action::Extra9Probe(_)));
    assert_eq!(decoded.binding().kind, 0x0501);
}

// --- test-local actions ------------------------------------------------------

/// Extra9-tier probe (test-local, kind 0x0501): `execute` returns the
/// encoded-size gas and touches no state — the e2e carrier for the x9
/// settlement law (spec 8.4).
#[action_derive::action(kind = 0x0501, tx_min = 1, scope = CALL, extra9 = true)]
pub struct Extra9Probe {
    pub marker: Uint1,
}

#[cfg(feature = "execute")]
impl base::action::ActionExec for Extra9Probe {
    fn execute(&self, _ctx: &mut dyn base::ledger::Ledger) -> sys::Ret<base::action::ActOut> {
        Ok(base::action::ActOut {
            gas: field::Encode::size(self) as u32,
            ret: vec![self.marker.uint()],
            hooks: base::action::HookList::empty(),
        })
    }
}

// --- helpers ----------------------------------------------------------------

fn acc(n: u8) -> sys::Account {
    sys::Account::create_by_secret_key_value([n; 32]).unwrap()
}

fn addr_of(a: &sys::Account) -> Address {
    Address::from(*a.address())
}

fn params() -> protocol::params::ProtocolParams {
    protocol::params::ProtocolParams::default()
}

/// A context with the param section injected, height 1, tx type 3, `main`
/// as the tx main and `fund_zhu` zhu credited to it. The meter starts
/// UNSTARTED (the type-3 init starts it; type-1/2 run unstarted).
fn flow_ctx<'a>(main: &Address, fund_zhu: u64) -> TestContext<'a> {
    let mut ctx = TestContext::new();
    ctx.env.height = 1;
    ctx.env.tx.ty = 3;
    ctx.env.tx.main = *main;
    let mut table = base::params::ParamTable::new();
    table.put(params()).unwrap();
    ctx.params = table;
    ctx.gas = GasMeter::unstarted();
    if fund_zhu > 0 {
        // E-T3: mainnet legs move the OLD-layout composite balance record.
        base::corestate::hac_add(ctx.layer(), main, &Amount::zhu(fund_zhu)).unwrap();
    }
    ctx
}

fn balance(ctx: &mut TestContext, addr: &Address) -> Amount {
    // E-T3: the hac segment of the composite record (old layout).
    base::corestate::CoreState::wrap(ctx.layer())
        .balance(addr)
        .unwrap()
        .map(|b| b.hacash)
        .unwrap_or_default()
}

fn fund(ctx: &mut TestContext, addr: &Address, zhu: u64) {
    base::corestate::hac_add(ctx.layer(), addr, &Amount::zhu(zhu)).unwrap();
}

/// Build a type-`ty` transaction from `actions`, signed exactly by `signers`
/// (mechanical `fill_sign_account`), with the given fee and gas_max byte.
fn build_tx(
    ty: u8,
    main: &Address,
    fee: Amount,
    gas_max: u8,
    actions: Vec<Action>,
    signers: &[&sys::Account],
) -> StandardTx<Action> {
    let mut b = TxBuilder::<Action, PreludeNoAction>::standard(ty, *main, fee).unwrap();
    for act in actions {
        b.push_action(act).unwrap();
    }
    if gas_max != 0 {
        b.set_gas_max(gas_max).unwrap();
    }
    let mut got_main = false;
    for acc in signers {
        if acc.address() == main.as_bytes() {
            got_main = true;
        }
        b.fill_sign_account(acc).unwrap();
    }
    assert!(got_main, "the tx main must always sign");
    match b.build() {
        base::types::Transaction::Standard(tx) => tx,
        _ => unreachable!("standard builder yields a standard tx"),
    }
}

/// Run the §8.6 flow attaching the sibling
/// adapter over the tx's own actions (the contract-5 shape).
fn run_flow(tx: &StandardTx<Action>, ctx: &mut TestContext) -> Rerr {
    // The engine derives the tx env slice from the transaction itself (old
    // apply loop): main, the address table (Ptr slots), type and fee.
    ctx.env.tx.main = tx.main();
    ctx.env.tx.addrs = tx.addrs();
    ctx.env.tx.ty = tx.ty();
    ctx.env.tx.fee = tx.fee().clone();
    let mut session = ctx.session();
    let siblings = protocol::exec::TxSiblings::new(tx.actions());
    session.set_siblings(Some(&siblings as &dyn SiblingActions));
    protocol::exec::execute_standard(tx, &mut session)
}

fn message(data: &[u8]) -> Action {
    Action::Message(Message {
        data: BytesW1::from(data.to_vec()).unwrap(),
    })
}

fn blob(data: &[u8]) -> Action {
    Action::Blob(Blob {
        data: BytesW2::from(data.to_vec()).unwrap(),
    })
}

// --- 1. placement adapter + topology precheck (spec 4.4) --------------------

#[test]
fn placement_adapter_reads_per_instance_facts() {
    let hac_to = Action::TransferHacTo(TransferHacTo::new(
        AddrOrPtr::Addr(addr_of(&acc(2))),
        Amount::zhu(1),
    ));
    let env_h = Action::EnvHeight(EnvHeight {});
    assert_eq!(Action::kind(&hac_to), crate_kind_of(&hac_to));
    assert_eq!(Action::scope(&hac_to), base::ActScope::CALL);
    assert_eq!(Action::min_tx_type(&hac_to), 1);
    assert_eq!(Action::scope(&env_h), base::ActScope::CALL_ONLY);
    assert_eq!(Action::min_tx_type(&env_h), 3);
    assert_eq!(Action::kind(&env_h), 0x0701);
    // The trait objects the flow uses agree with the enum inherent facts.
    // Old transfer.rs: only the From/FromTo variants declare a signer; the
    // To variants are signed by the tx main address alone.
    let req = ActionConf::req_sign(&hac_to, &[]).unwrap();
    assert!(req.is_empty(), "TransferHacTo declares no extra signer");
    let from = Action::TransferHacFrom(TransferHacFrom::new(
        AddrOrPtr::Addr(addr_of(&acc(3))),
        Amount::zhu(1),
    ));
    assert_eq!(ActionConf::req_sign(&from, &[]).unwrap().len(), 1);
}

fn crate_kind_of(a: &Action) -> u16 {
    match a {
        Action::TransferHacTo(_) => protocol::transfer::TransferHacTo::KIND,
        Action::EnvHeight(_) => protocol::envfunc::EnvHeight::KIND,
        _ => unreachable!("test helper"),
    }
}

#[test]
fn topology_rejects_all_guard_and_depth_overflow() {
    // All-guards: a tx of only payload carriers is a finding → the flow
    // gate turns the first finding into the tx error.
    let mut ctx = flow_ctx(&addr_of(&acc(1)), 0);
    let tx = build_tx(
        3,
        &addr_of(&acc(1)),
        Amount::zhu(1),
        0,
        vec![message(b"m"), blob(b"b")],
        &[&acc(1)],
    );
    let e = run_flow(&tx, &mut ctx).unwrap_err();
    assert!(e.msg.contains("cannot be all GUARD"), "{}", e.msg);

    // Depth: AstSelect nested beyond ast_tree_depth_max is a finding.
    let leaf = AstSelect {
        exe_min: 1,
        exe_max: 1,
        actions: vec![message(b"x")],
    };
    let mut deep = leaf;
    for _ in 0..params().ast_tree_depth_max as usize {
        deep = AstSelect {
            exe_min: 1,
            exe_max: 1,
            actions: vec![Action::AstSelect(deep)],
        };
    }
    let facts = protocol::level::topology_facts(3, &[Action::AstSelect(deep)], Some(0), 6, 200);
    assert!(
        facts.findings.iter().any(|f| f.contains("depth")),
        "{:?}",
        facts.findings
    );
}

/// TEX actions must form one contiguous segment; a second TEX action after
/// the segment closed is refused (old `execute_actions` law).
#[test]
fn tex_segment_must_be_contiguous() {
    let main = acc(1);
    let bundle = acc(7);
    let sign = {
        let cells = vec![TexCell::ZhuPay {
            haczhu: Fold64::from(1).unwrap(),
        }];
        let h = protocol::tex::tex_bundle_sign_stuff(&addr_of(&bundle), &cells);
        field::Sign::create_by(&bundle, &h)
    };
    let tex = |n: u64| {
        Action::TexCellExecute(TexCellExecute {
            addr: addr_of(&bundle),
            cells: ListW1::from(vec![TexCell::ZhuPay {
                haczhu: Fold64::from(n).unwrap(),
            }])
            .unwrap(),
            sign: sign.clone(),
        })
    };
    let mut ctx = flow_ctx(&addr_of(&main), 0);
    fund(&mut ctx, &addr_of(&bundle), 10);
    let tx = build_tx(
        3,
        &addr_of(&main),
        Amount::zhu(2),
        1,
        vec![tex(1), message(b"break"), tex(1)],
        &[&main],
    );
    let e = run_flow(&tx, &mut ctx).unwrap_err();
    // The §4.4 topology facts fire first: a second TEX action cannot open
    // another segment. (The "settlement can only run once" loop law stays
    // for the fast-sync path, pinned in the exec.rs unit tests.)
    assert!(
        e.msg
            .contains("TEX cell actions must form one contiguous segment"),
        "{}",
        e.msg
    );
}

// --- 2. AST container semantics through the enum (spec 8.5) -----------------

#[test]
fn ast_select_enum_min_max_revert_and_propagate() {
    let main = acc(1);
    let to = acc(2);
    let payer = acc(3);

    // Children: a funded transfer (succeeds), a reverting floor (skipped),
    // an unfunded transfer (hard error → propagates).
    let ok_child = || {
        Action::TransferHacTo(TransferHacTo::new(
            AddrOrPtr::Addr(addr_of(&to)),
            Amount::zhu(1),
        ))
    };
    let revert_child = || {
        Action::BalanceFloor(protocol::guard::BalanceFloor::new(
            AddrOrPtr::Addr(addr_of(&main)),
            Amount::zhu(u64::MAX / 2), // unreachable floor → revert
            field::Satoshi::from(0),
            field::DiamondNumber::default(),
        ))
    };
    // E-T3: an unfunded transfer is a REVERT under the mainnet legs (old
    // hac_sub reverts), so Select swallows it — the hard-error propagation
    // probe uses a pointer that cannot resolve (NOT_FOUND fault).
    let hard_child = || {
        Action::TransferHacFrom(TransferHacFrom::new(
            AddrOrPtr::from_ptr(9), // out of range: hard error at resolve
            Amount::zhu(5),
        ))
    };
    let revert_transfer_child = || {
        Action::TransferHacFrom(TransferHacFrom::new(
            AddrOrPtr::Addr(addr_of(&payer)), // never funded
            Amount::zhu(5),
        ))
    };

    let mut ctx = flow_ctx(&addr_of(&main), 1_000);
    // The container path charges snapshot gas directly: a started meter.
    ctx.gas = GasMeter::new(10_000);
    ctx.sign = Some(field::Sign::default());
    {
        let mut session = ctx.session();

        // exe_min ≤ exe_max ≤ num: revert skipped, ok counted, ret of the
        // last success (empty for a transfer).
        let sel = AstSelect {
            exe_min: 1,
            exe_max: 2,
            actions: vec![revert_child(), ok_child(), revert_child()],
        };
        let out = Action::AstSelect(sel).execute_in(&mut session).unwrap();
        assert_eq!(out.gas, 0, "container gas is 0 — the caller settles");
        assert!(out.ret.is_empty());

        // exe_max caps the successes: a third success never runs.
        let sel = AstSelect {
            exe_min: 1,
            exe_max: 1,
            actions: vec![ok_child(), ok_child()],
        };
        let _ = Action::AstSelect(sel).execute_in(&mut session).unwrap();

        // exe_min shortfall reverts the container. Run it INSIDE a chunk
        // (its parent container would open one): the successful child's
        // transfer rolls back with the container.
        let sel = AstSelect {
            exe_min: 2,
            exe_max: 2,
            actions: vec![ok_child(), revert_child()],
        };
        let e = session
            .run_ast(|s| Action::AstSelect(sel).execute_in(s))
            .unwrap_err();
        assert!(
            e.is_revert() && e.msg.contains("must succeed at least 2"),
            "{}",
            e.msg
        );

        // A hard (non-revert) error propagates and fails everything.
        let sel = AstSelect {
            exe_min: 1,
            exe_max: 1,
            actions: vec![hard_child()],
        };
        let e = Action::AstSelect(sel).execute_in(&mut session).unwrap_err();
        assert!(!e.is_revert(), "pointer resolve failure is a hard error");

        // An unfunded transfer REVERTS (mainnet legs), so Select skips it
        // (old §8.5 revert-skip law): exe_min 0 is trivially met and the
        // container succeeds having executed nothing.
        let sel = AstSelect {
            exe_min: 0,
            exe_max: 1,
            actions: vec![revert_transfer_child()],
        };
        let out = Action::AstSelect(sel).execute_in(&mut session).unwrap();
        assert_eq!(out.gas, 0, "container gas stays 0");

        // Select validation faults: min > max, max > num.
        let sel = AstSelect {
            exe_min: 2,
            exe_max: 1,
            actions: vec![ok_child()],
        };
        let e = Action::AstSelect(sel).execute_in(&mut session).unwrap_err();
        assert!(!e.is_revert());
        assert_eq!(e.msg, "action ast select max cannot be less than min");
        let sel = AstSelect {
            exe_min: 1,
            exe_max: 2,
            actions: vec![ok_child()],
        };
        let e = Action::AstSelect(sel).execute_in(&mut session).unwrap_err();
        assert!(!e.is_revert());
        assert_eq!(e.msg, "action ast select max cannot exceed list num");
    }
    // The two committed transfers landed; the shortfall container's child
    // rolled back with its chunk.
    assert_eq!(balance(&mut ctx, &addr_of(&to)), Amount::zhu(2));
}

// --- 3. the §8.6 type-3 flow: escrow → settle → refund, TEX bundle ----------

#[test]
fn type3_flow_gas_roundtrip_with_tex_bundle() {
    let main = acc(1);
    let bundle = acc(7);
    let peer = acc(8);
    let b_addr = addr_of(&bundle);

    // One signed bundle: bundle pays 5 zhu to `peer`, and gets 5 zhu from
    // the tx main (a directed get must source the main). Residuals cancel,
    // so the segment settlement passes.
    let cells = vec![
        TexCell::DirectedZhuPay {
            to: AddrOrPtr::Addr(addr_of(&peer)),
            haczhu: Fold64::from(5).unwrap(),
        },
        // The directed-get source is pinned to the transaction main
        // (Ptr(0)) by the exec-time form guard (old check_direct_get_form).
        TexCell::DirectedZhuGet {
            from: AddrOrPtr::Ptr(0),
            haczhu: Fold64::from(5).unwrap(),
        },
    ];
    let sign = {
        let h = protocol::tex::tex_bundle_sign_stuff(&b_addr, &cells);
        field::Sign::create_by(&bundle, &h)
    };
    let tx = build_tx(
        3,
        &addr_of(&main),
        Amount::zhu(2),
        99, // gas budget 111911
        vec![Action::TexCellExecute(TexCellExecute {
            addr: b_addr,
            cells: ListW1::from(cells).unwrap(),
            sign,
        })],
        &[&main],
    );
    // gas_max byte 99 (the cap byte): budget 111911 — comfortably above
    // the bundle's encoded-size charge.
    assert_eq!(params().decode_gas_budget(99), 111_911);

    // The cap-byte escrow at the floor price is 111911 x 5e10/1e6 u238
    // (= 56,000,000 zhu: 1 zhu = 100 u238), independent of the tx size.
    assert_eq!(
        params().decode_gas_budget(99) as i128 * 50_000_000_000i128 / 1_000_000,
        5_595_550_000i128
    );
    let mut ctx = flow_ctx(&addr_of(&main), 1_000_000_000);
    fund(&mut ctx, &b_addr, 10);
    let tx_hash = tx.hash();
    run_flow(&tx, &mut ctx).unwrap();

    // Balances: bundle → peer 5, main → bundle 5; the settlement account
    // untouched; bundle net unchanged.
    assert_eq!(balance(&mut ctx, &addr_of(&peer)), Amount::zhu(5));
    assert_eq!(balance(&mut ctx, &b_addr), Amount::zhu(10));
    assert_eq!(
        balance(&mut ctx, &protocol::params::SETTLEMENT_ADDR),
        Amount::zero()
    );

    // Gas law (spec 8.4, old dispatcher charge_top_extra9): the top path
    // charges ONLY extra9-tier actions (gas x 9). This bundle is zhu-only
    // (no asset cell), so NO burn is booked; the escrow initializes and the
    // full budget refunds. c7's WIP expected burn > 0 - that contradicted
    // the restored law and is corrected here.
    let totals = protocol::exec::totals_of(&mut ctx).unwrap();
    let burn = totals[3];
    assert_eq!(burn, 0, "a zhu-only bundle books no top-path burn");
    let expected_main_238 = Amount::zhu(1_000_000_000).to_238_u64().unwrap() as u128
        - Amount::zhu(2).to_238_u64().unwrap() as u128
        - Amount::zhu(5).to_238_u64().unwrap() as u128 // the directed get
        - burn;
    assert_eq!(
        balance(&mut ctx, &addr_of(&main)),
        Amount::unit238(u64::try_from(expected_main_238).unwrap()),
        "main pays fee + the directed get + the used gas burn (escrow refunded)"
    );
    assert_eq!(
        totals[0],
        Amount::zhu(2).to_238_u64().unwrap() as u128,
        "pay total = fee"
    );

    // Replay refusal: the same tx bytes fail prepare ("already exists").
    let e = run_flow(&tx, &mut ctx).unwrap_err();
    assert!(e.msg.contains("already exists"), "{}", e.msg);
    assert_eq!(
        protocol::exec::tx_height_of(&mut ctx, &tx_hash).unwrap(),
        Some(1)
    );
}

/// A bundle whose residuals do not cancel fails the segment settlement.
#[test]
fn tex_settlement_refuses_uncancelled_residuals() {
    let main = acc(1);
    let bundle = acc(7);
    let b_addr = addr_of(&bundle);
    let cells = vec![TexCell::ZhuPay {
        haczhu: Fold64::from(3).unwrap(),
    }];
    let sign = {
        let h = protocol::tex::tex_bundle_sign_stuff(&b_addr, &cells);
        field::Sign::create_by(&bundle, &h)
    };
    let tx = build_tx(
        3,
        &addr_of(&main),
        Amount::zhu(2),
        1,
        vec![Action::TexCellExecute(TexCellExecute {
            addr: b_addr,
            cells: ListW1::from(cells).unwrap(),
            sign,
        })],
        &[&main],
    );
    let mut ctx = flow_ctx(&addr_of(&main), 1_000_000);
    fund(&mut ctx, &b_addr, 10);
    let e = run_flow(&tx, &mut ctx).unwrap_err();
    assert_eq!(e.msg, "coin settlement check failed");
    // E-T3 (mainnet escrow model): nothing ever sits on the settlement
    // address; the ZhuPay debit vanishes into the escrow and stays moved
    // until the CALLER discards the tx scope (the engine rolls the block
    // back on a failed tx).
    assert_eq!(
        balance(&mut ctx, &protocol::params::SETTLEMENT_ADDR),
        Amount::zero()
    );
    assert_eq!(balance(&mut ctx, &b_addr), Amount::zhu(7));
}

// --- 4. repeat precheck laws e2e -------------------------------------------

#[test]
fn repeat_precheck_window_and_gas_budget() {
    let main = acc(1);
    let bundle = acc(7);
    let b_addr = addr_of(&bundle);
    let cells = vec![TexCell::ZhuPay {
        haczhu: Fold64::from(1).unwrap(),
    }];
    let sign = {
        let h = protocol::tex::tex_bundle_sign_stuff(&b_addr, &cells);
        field::Sign::create_by(&bundle, &h)
    };
    let repeat = || {
        Action::TexCellRepeat(TexCellRepeat {
            addr: b_addr,
            cells: ListW1::from(cells.clone()).unwrap(),
            times: Uint2::from(2),
            sign: sign.clone(),
        })
    };

    // No gas_max on a repeat-carrying tx is refused in precheck.
    let mut ctx = flow_ctx(&addr_of(&main), 1_000);
    fund(&mut ctx, &b_addr, 10);
    let tx = build_tx(
        3,
        &addr_of(&main),
        Amount::zhu(2),
        0,
        vec![repeat()],
        &[&main],
    );
    let e = run_flow(&tx, &mut ctx).unwrap_err();
    assert!(e.msg.contains("requires gas_max > 0"), "{}", e.msg);

    // The [800000, 802000) window refuses the repeat.
    let mut ctx = flow_ctx(&addr_of(&main), 1_000);
    ctx.env.height = 800_000;
    fund(&mut ctx, &b_addr, 10);
    let tx = build_tx(
        3,
        &addr_of(&main),
        Amount::zhu(2),
        1,
        vec![repeat()],
        &[&main],
    );
    let e = run_flow(&tx, &mut ctx).unwrap_err();
    assert!(
        e.msg.contains("TexCellRepeat not enabled at height 800000"),
        "{}",
        e.msg
    );
}

// --- 5. sibling syscalls (spec 8.8 readers) ---------------------------------

struct SibAdapter {
    messages: Vec<Vec<u8>>,
    blobs: Vec<Vec<u8>>,
}

impl SiblingActions for SibAdapter {
    fn messages(&self) -> Vec<&[u8]> {
        self.messages.iter().map(|m| m.as_slice()).collect()
    }
    fn blobs(&self) -> Vec<&[u8]> {
        self.blobs.iter().map(|b| b.as_slice()).collect()
    }
}

#[test]
fn sibling_syscalls_happy_and_error_paths() {
    let mut ctx = flow_ctx(&addr_of(&acc(1)), 0);
    ctx.sign = Some(field::Sign::default());
    let adapter = SibAdapter {
        messages: vec![b"hello".to_vec(), b"world".to_vec()],
        blobs: vec![vec![0xAA, 0xBB, 0xCC, 0xDD]],
    };
    let mut session = ctx.session();
    session.set_siblings(Some(&adapter as &dyn SiblingActions));

    // Raw syscall reads: the TRAIT execute_in path (the enum's inherent
    // execute_in is the top-admission entry — CALL_ONLY refuses there,
    // pinned separately in call_only_scope_admission).
    {
        let out = <Action as base::ActionExec>::execute_in(
            &Action::TxMessage(TxMessage {
                idx: Uint1::from(1u8),
            }),
            &mut session,
        )
        .unwrap();
        assert_eq!(out.ret, b"world");
        let e = <Action as base::ActionExec>::execute_in(
            &Action::TxMessage(TxMessage {
                idx: Uint1::from(2u8),
            }),
            &mut session,
        )
        .unwrap_err();
        assert_eq!(e.msg, "transaction message index 2 out of range");

        // …and refused with two.
        let e = <Action as base::ActionExec>::execute_in(
            &Action::TxMessageSingle(TxMessageSingle {}),
            &mut session,
        )
        .unwrap_err();
        assert_eq!(e.msg, "transaction must contain exactly one message");

        // TxBlob byte range (inclusive start, exclusive end) + bounds.
        let out = <Action as base::ActionExec>::execute_in(
            &Action::TxBlob(TxBlob {
                idx: Uint1::from(0u8),
                start: Uint2::from(1u16),
                end: Uint2::from(3u16),
            }),
            &mut session,
        )
        .unwrap();
        assert_eq!(out.ret, vec![0xBB, 0xCC]);
        let e = <Action as base::ActionExec>::execute_in(
            &Action::TxBlob(TxBlob {
                idx: Uint1::from(0u8),
                start: Uint2::from(2u16),
                end: Uint2::from(9u16),
            }),
            &mut session,
        )
        .unwrap_err();
        assert_eq!(e.msg, "blob range [2..9] out of range for size 4");

        // TxBlobSize u16 BE.
        let out = <Action as base::ActionExec>::execute_in(
            &Action::TxBlobSize(TxBlobSize {
                idx: Uint1::from(0u8),
            }),
            &mut session,
        )
        .unwrap();
        assert_eq!(out.ret, 4u16.to_be_bytes().to_vec());

        // TxMessageNum / TxBlobNum u8 counts.
        let out = <Action as base::ActionExec>::execute_in(
            &Action::TxMessageNum(TxMessageNum {}),
            &mut session,
        )
        .unwrap();
        assert_eq!(out.ret, vec![2u8]);
        let out = <Action as base::ActionExec>::execute_in(
            &Action::TxBlobNum(TxBlobNum {}),
            &mut session,
        )
        .unwrap();
        assert_eq!(out.ret, vec![1u8]);
    }
    // Happy with exactly one message (fresh borrow).
    {
        let one = SibAdapter {
            messages: vec![b"solo".to_vec()],
            blobs: vec![],
        };
        let mut s2 = ctx.session();
        s2.set_siblings(Some(&one as &dyn SiblingActions));
        let out = <Action as base::ActionExec>::execute_in(
            &Action::TxMessageSingle(TxMessageSingle {}),
            &mut s2,
        )
        .unwrap();
        assert_eq!(out.ret, b"solo");
    }

    // The host-ledger path (execute without a session) refuses.
    let e = Action::TxMessage(TxMessage {
        idx: Uint1::from(0u8),
    })
    .execute(&mut ctx)
    .unwrap_err();
    assert_eq!(
        e.msg,
        "message/blob syscalls need the sibling adapter of the execution session"
    );
}

/// The CALL_ONLY admission law through the enum entries: Top refused,
/// host-call (Call) admitted.
#[test]
fn call_only_scope_admission() {
    let mut ctx = flow_ctx(&addr_of(&acc(1)), 0);
    ctx.sign = Some(field::Sign::default());
    let env_h = Action::EnvHeight(EnvHeight {});

    // Top path refused by scope.
    {
        let mut session = ctx.session();
        let e = env_h.execute_in(&mut session).unwrap_err();
        assert!(
            e.msg.contains("does not allow execution from TOP"),
            "{}",
            e.msg
        );
    }
    // Host-call path admitted; the height rides the injected env. (The
    // enum's host-call entry zeroes ActOut.gas for non-extra9 arms — the
    // interpreter settles its own burn — so the wire-size gas law is pinned
    // on the ledger-level trait path.)
    let out = env_h.execute_ledger(&mut ctx).unwrap();
    assert_eq!(out.ret, 1u64.to_be_bytes().to_vec());
    let out = Action::EnvHeight(EnvHeight {}).execute(&mut ctx).unwrap();
    assert_eq!(out.ret, 1u64.to_be_bytes().to_vec());
    assert_eq!(
        out.gas as usize,
        field::Encode::size(&EnvHeight {}),
        "syscall gas = wire size"
    );

    // Direct admission check parity: Dispatcher::admit with Call passes.
    let addrs = Vec::new();
    Dispatcher::admit(
        &mut ctx,
        base::ActScope::CALL_ONLY,
        3,
        0,
        &addrs,
        base::ExecFrom::Call,
    )
    .unwrap();
}

// --- 6. RequiredSigners: the type-3 deterministic signer set ----------------

#[test]
fn required_signers_type3_deterministic_set() {
    let main = acc(1);
    let extra = acc(9);
    let m_addr = addr_of(&main);
    let e_addr = addr_of(&extra);

    let signers_action = || {
        Action::RequiredSigners(RequiredSigners::create_by(vec![AddrOrPtr::Addr(e_addr)]).unwrap())
    };
    // A terminal non-guard companion (RequiredSigners alone is all-GUARD).
    let companion = || {
        Action::TransferHacTo(TransferHacTo::new(
            AddrOrPtr::Addr(m_addr), // self-pay: no balance effect
            Amount::zhu(1),
        ))
    };

    // The enum forwards extra_signers per instance (the §8.8 replacement).
    let probe = build_tx(
        3,
        &m_addr,
        Amount::zhu(1),
        0,
        vec![signers_action(), companion()],
        &[&main],
    );
    assert_eq!(
        probe.declared_extra_signers().unwrap(),
        vec![e_addr],
        "declared extras resolve through the enum"
    );

    // c7's SEAM S1 is CLOSED by the merge: `intrinsic_req_sign` skips the
    // extras-declaring action per INSTANCE (the enum forwards
    // `extra_signers(&self, addrs)` per the amended trait, base 141c7b5), so
    // the action's own signers do NOT leak into R0 and the extras join E
    // (old codec/tx.rs:362 semantics). D = R0 union E = {main, extra}, sorted.
    let d = probe.deterministic_signers_vec().unwrap();
    let mut expected = vec![m_addr, e_addr];
    expected.sort();
    assert_eq!(
        d, expected,
        "deterministic type-3 set (sorted, exact-match target) = intrinsic union extras"
    );
    // Full sign/verify of the exact set: prepare's verify_type3_signatures_exact
    // reads the same computation; the main-only type-3 path is proven e2e in
    // type3_flow_gas_roundtrip_with_tex_bundle.
}

// --- 7. prelude wire + execution (spec 5.2 / 8.7) ---------------------------

#[test]
fn default_prelude_tx_wire_and_execute() {
    let a = addr_of(&acc(5));
    let tx = protocol::prelude::DefaultPreludeTx::new(
        a,
        Amount::mei(2),
        field::Fixed16::DEFAULT,
        Hash::DEFAULT,
    );
    let wire = tx.encode();
    assert_eq!(wire[0], base::types::TX_TYPE_PRELUDE, "type 0 body");
    let (back, used) = protocol::prelude::DefaultPreludeTx::decode(&wire).unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(back.encode(), wire);

    // Execute credits the reward to the address.
    let mut ctx = flow_ctx(&a, 0);
    {
        let mut session = ctx.session();
        protocol::exec::execute_prelude_default(&tx, &mut session).unwrap();
    }
    assert_eq!(balance(&mut ctx, &a), Amount::mei(2));
}

// --- 8. fast sync keeps only the signer cap (spec 8.6 tail) -----------------

#[test]
fn fast_sync_skips_prepare_but_keeps_signer_cap() {
    let main = acc(1);
    let to = acc(2);

    // The cap bounds the DECLARED signer set D (main + every action's
    // req_sign ∪ E) — not the signature list. A type-3 tx whose actions
    // declare more than max_type3_signers required signers fails precheck
    // even under fast sync (only the cap runs there).
    let mut ctx = flow_ctx(&addr_of(&main), 1_000_000_000);
    ctx.env.mode = base::tx_view::ExecMode::Sync;
    ctx.sign = Some(field::Sign::default());
    let mut b =
        TxBuilder::<Action, PreludeNoAction>::standard(3, addr_of(&main), Amount::zhu(1)).unwrap();
    b.set_gas_max(99).unwrap();
    // main = acc(1); the loop starts at 2 so every declared signer is
    // distinct from main: main + 200 declared = 201 > 200. Only the From
    // transfers declare a signer (old transfer.rs), so use TransferHacFrom.
    for n in 2..=(params().max_type3_signers as u8 + 1) {
        b.push_action(Action::TransferHacFrom(TransferHacFrom::new(
            AddrOrPtr::Addr(addr_of(&acc(n))),
            Amount::zero(),
        )))
        .unwrap();
    }
    // main + 200 declared = 201 > 200.
    b.fill_sign_account(&main).unwrap();
    let tx = match b.build() {
        base::types::Transaction::Standard(tx) => tx,
        _ => unreachable!(),
    };
    let mut session = ctx.session();
    let siblings = protocol::exec::TxSiblings::new(tx.actions());
    session.set_siblings(Some(&siblings as &dyn SiblingActions));
    let e = protocol::exec::execute_standard(&tx, &mut session).unwrap_err();
    assert!(
        e.msg.contains("signer count") && e.msg.contains("exceeds maximum"),
        "{}",
        e.msg
    );

    // Fast sync SKIPS the empty-actions prepare fact: a tx with actions ok.
    // (Contrast: under block mode the empty list faults in precheck.) The
    // plain funded transfer still lands under Sync.
    // A type-3 action settles gas to the meter, so the plain Sync tx also
    // carries a real budget.
    let mut ctx = flow_ctx(&addr_of(&main), 1_000_000_000);
    ctx.env.mode = base::tx_view::ExecMode::Sync;
    ctx.sign = Some(field::Sign::default());
    let tx = build_tx(
        3,
        &addr_of(&main),
        Amount::zhu(1),
        99,
        vec![Action::TransferHacTo(TransferHacTo::new(
            AddrOrPtr::Addr(addr_of(&to)),
            Amount::zhu(7),
        ))],
        &[&main],
    );
    let mut session = ctx.session();
    let siblings = protocol::exec::TxSiblings::new(tx.actions());
    session.set_siblings(Some(&siblings as &dyn SiblingActions));
    protocol::exec::execute_standard(&tx, &mut session).unwrap();
    assert_eq!(balance(&mut ctx, &addr_of(&to)), Amount::zhu(7));
}

// --- 9. the restored laws: extra9 settlement, legacy burn, replay, gates ----

/// The extra9 x9 law e2e (spec 8.4): a type-3 tx whose only action is the
/// test-local extra9 probe charges the meter gas x 9 at the top path; the
/// burn total books the converted used_net and the main pays fee + burn
/// (escrow refunds the rest). The non-extra9 counterpart (a plain HAC
/// transfer) books NO burn — the corrected c7 WIP expectation.
#[test]
fn extra9_times_nine_top_path_e2e() {
    let main = acc(1);
    let fund_zhu = 1_000_000_000u64;
    let fee = Amount::zhu(2);

    // extra9 probe: encoded size = kind(2) + marker(1) = 3; charge = 27.
    let tx = build_tx(
        3,
        &addr_of(&main),
        fee.clone(),
        99,
        vec![Action::Extra9Probe(Extra9Probe::new(Uint1::from(7)))],
        &[&main],
    );
    let probe_size = field::Encode::size(&Extra9Probe::new(Uint1::from(7)));
    assert_eq!(probe_size, 3, "kind prefix + one Uint1");
    let mut ctx = flow_ctx(&addr_of(&main), fund_zhu);
    ctx.sign = Some(field::Sign::default());
    run_flow(&tx, &mut ctx).unwrap();
    let meter_used = 3i64 * 9;
    let totals = protocol::exec::totals_of(&mut ctx).unwrap();
    let burn = totals[3];
    assert!(burn > 0, "the extra9 charge must book a burn");
    // main = fund - fee - burn; the unused escrow refunded in full.
    let expected_main = Amount::zhu(fund_zhu).to_238_u64().unwrap() as u128
        - fee.to_238_u64().unwrap() as u128
        - burn;
    assert_eq!(
        balance(&mut ctx, &addr_of(&main)),
        Amount::unit238(u64::try_from(expected_main).unwrap()),
        "main pays fee + the x9 burn, escrow refunds the rest"
    );
    // The burn total is the u238 conversion of the 27 gas units priced
    // like the flow does (fee_got in the pricing unit, floor-dominance, the
    // billing size as the denominator scale).
    let params = params();
    let price_fee = tx
        .fee_got()
        .to_unit_u128(protocol::params::FEE_PRICING_UNIT)
        .unwrap();
    let floor = params.floor_fee_purity_at(1) as u128;
    let purity_size = tx.billing_size().unwrap() as u128;
    let purity_fee = price_fee.max(floor * purity_size) as i128;
    let expected_burn =
        protocol::params::calc_burn_amount_238(meter_used, purity_fee, purity_size as i128)
            .unwrap()
            .to_238_u64()
            .unwrap() as u128;
    assert_eq!(
        burn, expected_burn,
        "burn = u238(used_net x purity_fee / (size x scale))"
    );

    // Plain (non-extra9) action in the same shape: NO top-path charge, so
    // the burn total stays 0 (the corrected law; c7's WIP expected burn>0).
    let plain = build_tx(
        3,
        &addr_of(&main),
        fee,
        99,
        vec![Action::TransferHacTo(TransferHacTo::new(
            AddrOrPtr::Addr(addr_of(&main)),
            Amount::zhu(1),
        ))],
        &[&main],
    );
    let mut ctx = flow_ctx(&addr_of(&main), fund_zhu);
    ctx.sign = Some(field::Sign::default());
    run_flow(&plain, &mut ctx).unwrap();
    let totals = protocol::exec::totals_of(&mut ctx).unwrap();
    assert_eq!(totals[3], 0, "a plain action books no top-path gas burn");
}

/// Legacy extra9 discount (non-type-3): the tx pays the FULL fee, the
/// miner receives fee_got (= fee - 1 unit), and the difference books as a
/// burn record (old tx_fee_burn90_238). Type 1/2 settle no gas.
#[test]
fn fee_deduct_and_legacy_extra9_burn_record() {
    let main = acc(1);
    let fund_zhu = 1_000_000_000u64;
    let fee = Amount::zhu(2);
    let tx = build_tx(
        2,
        &addr_of(&main),
        fee.clone(),
        0,
        vec![Action::Extra9Probe(Extra9Probe::new(Uint1::from(1)))],
        &[&main],
    );
    assert_eq!(
        tx.fee_got(),
        fee.unit_sub(1).unwrap(),
        "extra9 discount: fee_got = fee - 1 unit"
    );
    let mut ctx = flow_ctx(&addr_of(&main), fund_zhu);
    ctx.env.tx.ty = 2;
    ctx.sign = Some(field::Sign::default());
    run_flow(&tx, &mut ctx).unwrap();

    let totals = protocol::exec::totals_of(&mut ctx).unwrap();
    assert_eq!(
        totals[0],
        fee.to_238_u64().unwrap() as u128,
        "fee PAY total = full fee"
    );
    assert_eq!(
        totals[1],
        tx.fee_got().to_238_u64().unwrap() as u128,
        "fee GOT total = discounted"
    );
    assert_eq!(
        totals[2],
        (fee.to_238_u64().unwrap() - tx.fee_got().to_238_u64().unwrap()) as u128,
        "the one-unit discount books as the legacy burn record"
    );
    assert_eq!(totals[3], 0, "type 1/2 settle no gas");
    // The main pays exactly the full fee.
    assert_eq!(
        balance(&mut ctx, &addr_of(&main)),
        Amount::zhu(fund_zhu - 2),
        "main = fund - fee"
    );
}

/// A standard transaction cannot execute twice under the ordinary rules.
#[test]
fn replay_rejected() {
    let main = acc(1);
    let receiver = acc(2);
    let tx = build_tx(
        3,
        &addr_of(&main),
        Amount::zhu(1),
        0,
        vec![Action::TransferHacTo(TransferHacTo::new(
            AddrOrPtr::Addr(addr_of(&receiver)),
            Amount::zhu(1),
        ))],
        &[&main],
    );
    let mut ctx = flow_ctx(&addr_of(&main), 1_000_000_000);
    ctx.sign = Some(field::Sign::default());
    run_flow(&tx, &mut ctx).unwrap();
    let e = run_flow(&tx, &mut ctx).unwrap_err();
    assert!(e.msg.contains("already exists"), "{}", e.msg);
}

/// Full preparation respects the configured last height for type 1.
/// Trusted replay retains its preparation bypass.
#[test]
fn type1_deprecated_gate() {
    let main = acc(1);
    let to = acc(2);
    let tx = build_tx(
        1,
        &addr_of(&main),
        Amount::zhu(1),
        0,
        vec![Action::TransferHacTo(TransferHacTo::new(
            AddrOrPtr::Addr(addr_of(&to)),
            Amount::zhu(3),
        ))],
        &[&main, &to],
    );

    let mut ctx = flow_ctx(&addr_of(&main), 1_000_000_000);
    let e = run_flow(&tx, &mut ctx).unwrap_err();
    assert_eq!(e.msg, "Type 1 transactions are disabled");
    assert_eq!(balance(&mut ctx, &addr_of(&to)), Amount::zero());

    let historical_ctx = |height| {
        let mut ctx = flow_ctx(&addr_of(&main), 1_000_000_000);
        ctx.params.put_replace(protocol::params::ProtocolParams {
            type1_deprecated_after_height: 33_033,
            ..params()
        });
        ctx.env.height = height;
        ctx
    };

    let mut ctx = historical_ctx(33_033);
    run_flow(&tx, &mut ctx).unwrap();
    assert_eq!(balance(&mut ctx, &addr_of(&to)), Amount::zhu(3));

    let mut ctx = historical_ctx(33_034);
    let e = run_flow(&tx, &mut ctx).unwrap_err();
    assert_eq!(
        e.msg,
        "Type 1 transactions have been deprecated after height 33,033"
    );

    let mut ctx = historical_ctx(33_034);
    ctx.env.mode = base::tx_view::ExecMode::Sync;
    run_flow(&tx, &mut ctx).unwrap();
    assert_eq!(balance(&mut ctx, &addr_of(&to)), Amount::zhu(3));
}

/// A non-type-3 transaction carrying an AST container is rejected in
/// prepare (old exec/tx.rs:297-302); fast sync skips the check with the
/// rest of prepare.
#[test]
fn non_type3_with_ast_container_rejected() {
    let main = acc(1);
    let tx = build_tx(
        2,
        &addr_of(&main),
        Amount::zhu(1),
        0,
        vec![Action::AstSelect(AstSelect {
            exe_min: 1,
            exe_max: 1,
            actions: vec![Action::TransferHacTo(TransferHacTo::new(
                AddrOrPtr::Addr(addr_of(&acc(2))),
                Amount::zero(),
            ))],
        })],
        &[&main],
    );
    let mut ctx = flow_ctx(&addr_of(&main), 1_000_000_000);
    ctx.env.tx.ty = 2;
    ctx.sign = Some(field::Sign::default());
    let e = run_flow(&tx, &mut ctx).unwrap_err();
    // Two gates refuse the shape; either firing rejects the tx: the 4.4
    // walk's per-node min-tx-type check (AstSelect requires type 3) fires
    // first, prepare's AST-container fact is the second net.
    assert!(
        e.msg.contains("requires tx type >= 3")
            || e.msg.contains("cannot include AST control-flow actions"),
        "{}",
        e.msg
    );
}

/// Decode-depth law through the REAL enum (spec 4.3): 64 nested AstSelects
/// decode; 65 are invalid_format. (The topology depth cap — 6 — is the
/// precheck bound and is covered by topology_rejects_all_guard_and_depth_overflow.)
#[test]
fn ast_decode_depth_64_65_through_real_enum() {
    let leaf = || AstSelect {
        exe_min: 0,
        exe_max: 0,
        actions: Vec::new(),
    };
    let nest = |inner: AstSelect| AstSelect {
        exe_min: 0,
        exe_max: 1,
        actions: vec![Action::AstSelect(inner)],
    };
    // 64 selects: the outermost sits at depth 0, the innermost at 63.
    let mut ok = leaf();
    for _ in 0..63 {
        ok = nest(ok);
    }
    let bytes = field::Encode::encode(&Action::AstSelect(ok.clone()));
    let (back, used) = Action::decode(&bytes).unwrap();
    assert_eq!(used, bytes.len(), "exact consumption");
    assert!(matches!(back, Action::AstSelect(_)));

    // One more level: entering the 65th container is invalid_format.
    let too_deep = nest(ok);
    let bytes = field::Encode::encode(&Action::AstSelect(too_deep));
    let e = Action::decode(&bytes).unwrap_err();
    assert!(e.is(sys::codes::INVALID_FORMAT), "{:?}", e);
}

/// A main call fails at the VM boundary if the chain has no factory.
#[test]
fn contract_action_requires_a_vm() {
    use protocol::contract::ContractMainCall;

    let main = acc(1);
    let call = ContractMainCall::new(
        field::Fixed3::default(),
        field::Uint1::from(0u8),
        field::BytesW2::from(vec![0xef]).unwrap(),
    );
    let tx = build_tx(
        3,
        &addr_of(&main),
        Amount::zhu(1),
        200, // gas budget: u8-tier like the other flow rows
        vec![Action::ContractMainCall(call)],
        &[&main],
    );

    let mut ctx = flow_ctx(&addr_of(&main), 1_000_000_000);
    ctx.sign = Some(field::Sign::default());
    {
        let mut session = ctx.session();
        let siblings = protocol::exec::TxSiblings::new(tx.actions());
        session.set_siblings(Some(&siblings as &dyn SiblingActions));
        let e = protocol::exec::execute_standard(&tx, &mut session)
            .err()
            .expect("a VM request requires a factory");
        assert!(
            e.origin == sys::origin::NO_PORT,
            "expected the missing VM error, got {}",
            e.msg
        );
    }
}

// ---------------------------------------------------------------------------
// Mainnet golden transaction vectors through the REAL protocol action set
// ---------------------------------------------------------------------------

/// The three locked mainnet vectors (old `std_tx_golden_vectors`): decode the
/// full wire with the real action enum (kind dispatch, AddrOrPtr, Amount wire,
/// SignW2), check both hash mirrors and re-encode byte-for-byte.
#[test]
fn golden_std_tx_vectors_roundtrip_through_the_real_action_enum() {
    use base::types::{Transaction as BTrans, TxProtocol as _, TxSign as _};
    use fixtures::tx::STD_TX_VECTORS;
    use fixtures::{hex_decode, hex_encode};

    assert_eq!(STD_TX_VECTORS.len(), 3);
    for v in STD_TX_VECTORS {
        for (hex, label) in [(v.unsigned_hex, "unsigned"), (v.signed_hex, "signed")] {
            let bytes = hex_decode(hex);
            let (decoded, used) =
                <BTrans<Action, PreludeNoAction> as field::Decode>::decode(&bytes)
                    .unwrap_or_else(|e| panic!("{} {label}: decode failed: {}", v.name, e.msg));
            assert_eq!(used, bytes.len(), "{} {label}: exact consumption", v.name);
            match &decoded {
                BTrans::Standard(std) => {
                    assert_eq!(std.ty(), v.tx_type, "{} {label}: ty", v.name);
                    assert_eq!(
                        hex_encode(&std.encode()),
                        hex,
                        "{} {label}: re-encode equals wire",
                        v.name
                    );
                    assert_eq!(
                        hex_encode(std.hash().as_ref()),
                        v.hash_hex,
                        "{} {label}: hash()",
                        v.name
                    );
                    assert_eq!(
                        hex_encode(std.hash_with_fee().as_ref()),
                        v.hash_with_fee_hex,
                        "{} {label}: hash_with_fee()",
                        v.name
                    );
                }
                BTrans::Prelude(_) => panic!("{}: expected a standard tx", v.name),
            }
        }
    }
}

#[test]
fn type3_drains_the_active_vm_once_before_gas_settlement() {
    use base::port::{EntryOutcome, Vm, VmHost, VmRequest, VmRet, VmSnapshot};

    #[derive(Default)]
    struct Probe(Vec<&'static str>);
    impl Vm for Probe {
        fn execute(&mut self, _: &mut VmHost<'_>, request: VmRequest) -> sys::Ret<EntryOutcome> {
            assert!(matches!(request, VmRequest::Main(_)));
            self.0.push("main");
            Ok(EntryOutcome { ret: VmRet::Ack, gas_used: 0 })
        }
        fn drain_deferred(&mut self, host: &mut VmHost<'_>) -> Rerr {
            assert!(host.ledger_mut().gas().running());
            self.0.push("drain");
            Ok(())
        }
        fn snapshot(&mut self) -> sys::Ret<VmSnapshot> { Ok(VmSnapshot::new(())) }
        fn restore(&mut self, _: VmSnapshot) -> Rerr { Ok(()) }
        fn rollback_cold(&mut self) -> Rerr { Ok(()) }
    }

    let main = acc(1);
    let call = ContractMainCall::new(
        field::Fixed3::default(),
        field::Uint1::from(0u8),
        field::BytesW2::from(vec![0xef]).unwrap(),
    );
    let tx = build_tx(3, &addr_of(&main), Amount::zhu(1), 200,
        vec![Action::ContractMainCall(call)], &[&main]);
    let mut probe = Probe::default();
    let mut ctx = flow_ctx(&addr_of(&main), 1_000_000_000);
    ctx.sign = Some(field::Sign::default());
    ctx.attach_vm(&mut probe);
    run_flow(&tx, &mut ctx).unwrap();
    assert!(ctx.gas().settled());
    drop(ctx);
    assert_eq!(probe.0, ["main", "drain"]);
}
