//! Mock `base` for the action-derive integration tests.
//!
//! PATH RULE (pinned): the macros must expand against the REAL crates with
//! DEFAULT paths in a leaf crate that depends on crates named `base`/`field`
//!/`sys`. Every emitted path is module-qualified against the real layout
//! (`base::action::*`, `base::exec_session::ExecSession`,
//! `base::runtime::Dispatcher`, `base::ledger::Ledger`,
//! `base::tx_view::{TxView, Env, ExecMode}`), so this mirror provides the
//! SAME module layout with thin shims, and the trait blocks match the REAL
//! base signatures exactly (protocol/base/src/action.rs, tx_view.rs,
//! ledger.rs, exec_session.rs). Narrowed payload types and the two documented
//! mock extensions (`ExecParams` on `TxView`, `log` on `Ledger`) keep the
//! fixtures small; the generated code never relies on them being wider.

pub use sys::{Error, ErrorKind, Rerr, Ret};

use sys::codes;

// Field roots the test fixtures name through `base::` (the real base does
// not re-export these; the mock keeps the ergonomic aliases the fixtures
// were written against).
pub use field::{Address, Json};

// ---------------------------------------------------------------------------
// action module (real base: base/src/action.rs)
// ---------------------------------------------------------------------------

/// Where an action may run from (spec 4.4, three kinds on mainnet).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ExecFrom {
    #[default]
    Top,
    Ast,
    Call,
}

impl ExecFrom {
    pub fn name(self) -> &'static str {
        match self {
            ExecFrom::Top => "TOP",
            ExecFrom::Ast => "AST",
            ExecFrom::Call => "CALL",
        }
    }
}

impl std::fmt::Display for ExecFrom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Top-level presence rule checked at tx precheck (spec 4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopRule {
    None,
    Only,
    OnlyCanWithGuard,
    Unique,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ScopeKind {
    #[default]
    Top,
    Ast,
    Guard,
    Call,
}

/// Scope = kind + top rule + AST/call allowance (real base shape: private
/// kind field + the nine constants).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActScope {
    kind: ScopeKind,
    pub top: Option<TopRule>,
    pub allow_ast: bool,
    pub allow_call: bool,
}

impl Default for ActScope {
    fn default() -> Self {
        Self::TOP
    }
}

impl ActScope {
    pub const TOP: Self = Self {
        kind: ScopeKind::Top,
        top: Some(TopRule::None),
        allow_ast: false,
        allow_call: false,
    };
    pub const TOP_ONLY: Self = Self {
        kind: ScopeKind::Top,
        top: Some(TopRule::Only),
        allow_ast: false,
        allow_call: false,
    };
    pub const TOP_ONLY_CAN_WITH_GUARD: Self = Self {
        kind: ScopeKind::Top,
        top: Some(TopRule::OnlyCanWithGuard),
        allow_ast: false,
        allow_call: false,
    };
    pub const TOP_UNIQUE: Self = Self {
        kind: ScopeKind::Top,
        top: Some(TopRule::Unique),
        allow_ast: false,
        allow_call: false,
    };
    pub const AST: Self = Self {
        kind: ScopeKind::Ast,
        top: Some(TopRule::None),
        allow_ast: true,
        allow_call: false,
    };
    pub const GUARD: Self = Self {
        kind: ScopeKind::Guard,
        top: Some(TopRule::None),
        allow_ast: true,
        allow_call: false,
    };
    pub const TOP_GUARD_UNIQUE: Self = Self {
        kind: ScopeKind::Guard,
        top: Some(TopRule::Unique),
        allow_ast: false,
        allow_call: false,
    };
    pub const CALL: Self = Self {
        kind: ScopeKind::Call,
        top: Some(TopRule::None),
        allow_ast: true,
        allow_call: true,
    };
    pub const CALL_ONLY: Self = Self {
        kind: ScopeKind::Call,
        top: None,
        allow_ast: false,
        allow_call: true,
    };

    /// Top origins consult the top rule; Ast/Call consult the flags.
    pub fn allows(&self, from: ExecFrom) -> bool {
        match from {
            ExecFrom::Top => self.top.is_some(),
            ExecFrom::Ast => self.allow_ast,
            ExecFrom::Call => self.allow_call,
        }
    }

    pub const fn is_guard(self) -> bool {
        matches!(self.kind, ScopeKind::Guard)
    }

    pub fn top_rule(&self) -> Option<TopRule> {
        self.top
    }
}

/// Address reference inside intents: re-exported from field (the real
/// surface — transfer endpoint fields are `field::AddrOrPtr`).
pub use field::AddrOrPtr;

/// Repeat expansion shape (real base: `RepeatShape { repeats, cells }`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepeatShape {
    pub repeats: u32,
    pub cells: u32,
}

/// The four transfer asset kinds. The mock narrows the payload types to what
/// the fixtures use (real: `Hac(Amount) / Sat(Satoshi) /
/// Diamond(DiamondNameListMax200) / Asset(AssetAmt)`; the Hacd payload wrap
/// emission is exercised only against the real field).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferAsset {
    Hac(field::Amount),
    Sat(field::Amount),
    Diamond(u64),
    Asset(u32),
}

/// Declared transfer intent; `None` endpoints mean the tx main account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferIntent {
    pub from: Option<AddrOrPtr>,
    pub to: Option<AddrOrPtr>,
    pub asset: TransferAsset,
}

/// The narrow hook list (mock placeholder; real one carries
/// authorize/receive `ResolvedTransfer` items).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HookList;

impl HookList {
    pub fn empty() -> Self {
        HookList
    }
}

/// Output of a successful action (spec 4.1: gas for the caller to settle,
/// ret for the host call, hooks for the narrow list).
#[derive(Clone, Debug, PartialEq)]
pub struct ActOut {
    pub gas: u32,
    pub ret: Vec<u8>,
    pub hooks: HookList,
}

impl ActOut {
    pub fn none() -> Self {
        ActOut {
            gas: 0,
            ret: Vec::new(),
            hooks: HookList::empty(),
        }
    }
}

/// Nested branch report for precheck, signature collection and SDK trees.
pub struct NestedActions<'a, A> {
    pub depth_inc: usize,
    pub branches: Vec<Vec<&'a A>>,
}

impl<'a, A> NestedActions<'a, A> {
    /// All branch children flattened (branch order preserved).
    pub fn flatten(&self) -> Vec<&'a A> {
        let mut out = Vec::new();
        for branch in &self.branches {
            out.extend(branch.iter().copied());
        }
        out
    }
}

// ---------------------------------------------------------------------------
// The four action traits (spec 4.1, real base signatures)
// ---------------------------------------------------------------------------

pub trait ActionWire: field::Encode + field::Decode + Send + Sync {
    const NAME: &'static str;
    /// depth is the number of container levels already entered. The default
    /// shape ignores it; only the AST containers override.
    fn decode_in(cur: &mut field::Cursor, depth: u8) -> Ret<Self> {
        let _ = depth;
        cur.read::<Self>()
    }
    /// Per-instance name accessor (spec 4.2 table). Real base default:
    /// `Self::NAME`.
    fn name(&self) -> &'static str {
        Self::NAME
    }
}

pub trait ActionConf: ActionWire {
    const KIND: u16;
    const SCOPE: ActScope;
    const MIN_TX_TYPE: u8;
    fn declared_intent(&self) -> Option<TransferIntent> {
        None
    }
    fn req_sign(&self, addrs: &[Address]) -> Ret<Vec<Address>> {
        let _ = addrs;
        Ok(Vec::new())
    }
    fn extra9(&self) -> bool {
        false
    }
    fn required_flags(&self) -> u64 {
        0
    }
    fn nested(&self) -> Option<NestedActions<'_, Self>> {
        None
    }
    /// spec 4.2 per-instance accessors; real base defaults read the consts.
    fn kind(&self) -> u16 {
        Self::KIND
    }
    fn scope(&self) -> ActScope {
        Self::SCOPE
    }
    fn min_tx_type(&self) -> u8 {
        Self::MIN_TX_TYPE
    }
    // ---- spec 4.8 downcast replacements (real base signatures) ----
    fn repeat_expand(&self) -> Option<RepeatShape> {
        None
    }
    fn extra_signers(&self, addrs: &[Address]) -> Ret<Vec<Address>> {
        let _ = addrs;
        Ok(Vec::new())
    }
    fn message_bytes(&self) -> Option<&[u8]> {
        None
    }
    fn chain_id_guard(&self, _chain_id: u32) -> Option<Rerr> {
        None
    }
    fn blob_bytes(&self) -> Option<&[u8]> {
        None
    }
}

pub trait ActionDescribe: ActionConf {
    fn description(&self) -> String;
    fn schema(&self) -> Option<&'static field::ActionSchema>;
    fn to_json(&self, out: &mut Json);
    /// depth meaning as in decode_in.
    fn from_json(json: &str, depth: u8) -> Ret<Self>;
}

#[cfg(feature = "execute")]
pub trait ActionExec: ActionConf {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut>;
    /// Real base default: forward to `execute` on the session ledger.
    fn execute_in(&self, session: &mut ExecSession<'_, '_>) -> Ret<ActOut> {
        self.execute(session.ledger_mut())
    }
}

// ---------------------------------------------------------------------------
// tx_view module (real base: base/src/tx_view.rs)
// ---------------------------------------------------------------------------

/// Consensus activation flags (real base shape: `UpgradeFlags(pub u64)`).
#[derive(Clone, Copy, Debug, Default)]
pub struct UpgradeFlags(pub u64);

/// How this execution was reached (real base: Rebuild/Replay/Sync; Sync
/// skips the prepare phase).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ExecMode {
    #[default]
    Rebuild,
    Replay,
    Sync,
}

/// Per-transaction environment slice (real base shape: ty, main, addrs,
/// fee).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxEnv {
    pub ty: u8,
    pub main: Address,
    pub addrs: Vec<Address>,
    pub fee: u64,
}

impl Default for TxEnv {
    fn default() -> Self {
        TxEnv {
            ty: 1,
            main: Address::from_bytes([0u8; 21]),
            addrs: Vec::new(),
            fee: 0,
        }
    }
}

/// Full execution environment (real base carries chain_id/height/flags/
/// mint_params/mode/tx; the mock narrows mint_params away and keeps the
/// fields the emitted code and fixtures read).
#[derive(Clone, Debug, Default)]
pub struct Env {
    pub height: u64,
    pub flags: UpgradeFlags,
    /// D10 block-level facts (mirror of the real Env).
    pub block_hash: field::Hash,
    pub block_author: Option<Address>,
    pub tx: TxEnv,
}

/// Execution parameters the container logic reads from the environment.
/// NOTE: the REAL base has no `exec_params()` — leaves pass the
/// `exec_params:` DSL key of `baseline_types!` pointing at their own
/// reader. The mock keeps it only so the key-less fallback emission stays
/// testable.
#[derive(Clone, Copy, Debug)]
pub struct ExecParams {
    /// Charged before every AST child run.
    pub ast_snapshot_try_gas: i64,
    /// Cap the container logic validates the child count against.
    pub tx_actions_max: usize,
}

/// Gas meter stub: total charged so far (real base settles in i64 with the
/// old state machine; the stub only counts).
#[derive(Debug, Default)]
pub struct GasMeter {
    pub charged: u64,
}

impl GasMeter {
    pub fn charge(&mut self, amount: i64) -> Rerr {
        self.charged += amount.max(0) as u64;
        Ok(())
    }
}

/// Read-only execution environment (the real pinned surface, contract 5:
/// untyped env reads through `env()`).
pub trait TxView: Send {
    fn env(&self) -> &Env;
    /// Pre-batch-2 mock extension: the key-less `exec_params` fallback of
    /// the generated AST entries. Real leaves supply the `exec_params:`
    /// DSL key instead.
    fn exec_params(&self) -> ExecParams;
    fn exec_from(&self) -> ExecFrom;
}

// ---------------------------------------------------------------------------
// ledger module (real base: base/src/ledger.rs)
// ---------------------------------------------------------------------------

/// Mutable ledger half (narrowed to the surface the emitted dispatch and the
/// AST seam touch).
pub trait Ledger: TxView {
    fn gas(&mut self) -> &mut GasMeter;
    fn receipt_features(&self) -> u64 { 0 }
    fn record_event(&mut self, _event: crate::receipt::EventData) {}
    fn push_action_path(&mut self, _index: u32) {}
    fn pop_action_path(&mut self) {}
    fn set_exec_from(&mut self, f: ExecFrom);
    /// Signature check for one required signer (mock: accepted or not).
    fn check_sign(&mut self, addr: &Address) -> Rerr;
    /// AST state chunk boundaries.
    fn begin_ast(&mut self) -> Rerr;
    fn end_ast(&mut self, commit: bool) -> Rerr;
    /// Free-form log channel for the tests (real ledger: emit_log).
    fn log(&mut self, entry: String);
}

// ---------------------------------------------------------------------------
// exec_session module (real base: base/src/exec_session.rs)
// ---------------------------------------------------------------------------

/// Empty VM slot for generated-action tests.
pub struct VmSlot<'a>(std::marker::PhantomData<&'a mut ()>);

impl VmSlot<'_> {
    pub fn empty() -> Self {
        Self(std::marker::PhantomData)
    }
}

/// Session stub for the generated-action tests. The real session manages
/// the VM slot and gas checkpoint during AST rollback.
pub struct ExecSession<'s, 'p> {
    ledger: &'s mut dyn Ledger,
    _vm: &'s mut VmSlot<'p>,
}

impl<'s, 'p> ExecSession<'s, 'p> {
    pub fn new(ledger: &'s mut dyn Ledger, vm: &'s mut VmSlot<'p>) -> Self {
        ExecSession { ledger, _vm: vm }
    }

    pub fn ledger(&self) -> &dyn Ledger {
        self.ledger
    }

    pub fn ledger_mut(&mut self) -> &mut dyn Ledger {
        self.ledger
    }

    /// AST child rule: open a state chunk, run `f`, commit on Ok and discard
    /// on Err. Faults are not swallowed here (AstSelect skips reverts only).
    /// The real session also snapshots/restores VM volatile state and the gas
    /// rebate counter on revert.
    pub fn run_ast<T>(&mut self, f: impl FnOnce(&mut Self) -> Ret<T>) -> Ret<T> {
        self.ledger.begin_ast()?;
        let result = f(self);
        let commit = result.is_ok();
        if let Err(end) = self.ledger.end_ast(commit) {
            return match result {
                Ok(_) => Err(end),
                Err(e) => Err(sys::Error::new(e.kind.merge_upgrade(end.kind), e.msg)),
            };
        }
        result
    }
}

// ---------------------------------------------------------------------------
// runtime module (real base: base/src/runtime.rs)
// ---------------------------------------------------------------------------

/// THE admission function (spec 8.2 checks 1-4; check 5, the exec-source
/// set/restore, wraps the dispatch call and is emitted by the macros).
///
/// `base::runtime::Dispatcher::admit(ctx, scope, min_tx_type, required_flags,
/// &req_sign_addrs, from) -> Ret<()>`. Gas is NOT charged here.
pub mod runtime {
    use super::{codes, ActOut, ActScope, Address, ExecFrom, ExecSession, Ledger, Ret};

    pub struct Dispatcher;

    impl Dispatcher {
        pub fn trigger_hooks(_session: &mut ExecSession<'_, '_>, _out: &ActOut) -> Ret<()> {
            Ok(())
        }

        pub fn admit(
            ctx: &mut dyn Ledger,
            scope: ActScope,
            min_tx_type: u8,
            required_flags: u64,
            req_sign_addrs: &[Address],
            from: ExecFrom,
        ) -> Ret<()> {
            if !scope.allows(from) {
                return Err(sys::errc(
                    codes::INVALID_FORMAT,
                    format!("action scope does not allow {}", from.name()),
                ));
            }
            if ctx.env().tx.ty < min_tx_type {
                return Err(sys::errc(
                    codes::INVALID_FORMAT,
                    format!(
                        "action requires tx type >= {} but got {}",
                        min_tx_type,
                        ctx.env().tx.ty
                    ),
                ));
            }
            let need = required_flags;
            if need & !ctx.env().flags.0 != 0 {
                return Err(sys::errc(
                    codes::INVALID_FORMAT,
                    format!("action not activated (flags need {need:#x})"),
                ));
            }
            let mut seen: Vec<Address> = Vec::new();
            for addr in req_sign_addrs {
                if seen.contains(addr) {
                    continue;
                }
                seen.push(*addr);
                if addr.is_privkey() {
                    ctx.check_sign(addr)?;
                }
            }
            Ok(())
        }
    }

    /// Exec-origin RAII guard (real base: restore even on error).
    pub struct ExecFromGuard<'a> {
        ctx: &'a mut dyn Ledger,
        prev: ExecFrom,
    }

    impl<'a> ExecFromGuard<'a> {
        pub fn enter(ctx: &'a mut dyn Ledger, from: ExecFrom) -> Self {
            let prev = ctx.exec_from();
            ctx.set_exec_from(from);
            ExecFromGuard { ctx, prev }
        }
    }

    impl Drop for ExecFromGuard<'_> {
        fn drop(&mut self) {
            self.ctx.set_exec_from(self.prev);
        }
    }
}

// ---------------------------------------------------------------------------
// Module shims: the emitted paths are module-qualified against the REAL
// layout (path rule). Every shim is a re-export of the definitions above.
// ---------------------------------------------------------------------------

pub mod action {
    #[cfg(feature = "execute")]
    pub use super::ActionExec;
    pub use super::{
        ActOut, ActScope, ActionConf, ActionDescribe, ActionWire, ExecFrom, HookList,
        NestedActions, RepeatShape, TopRule, TransferAsset, TransferIntent,
    };
    pub use field::AddrOrPtr;
}

pub mod tx_view {
    pub use super::{Env, ExecMode, ExecParams, GasMeter, TxEnv, TxView, UpgradeFlags};
}

pub mod ledger {
    pub use super::Ledger;
}

pub mod exec_session {
    pub use super::ExecSession;
}

/// The receipt events consumed by the shared AST runtime.
pub mod receipt {
    pub const AST: u64 = 1 << 1;

    pub enum EventData {
        AstSelect { count: u32, selected: Vec<u8> },
        AstIf { condition: bool },
    }
}

// Exercise production admission and AST control flow with the mock session.
#[cfg(feature = "execute")]
#[path = "../../../../base/src/action_runtime.rs"]
pub mod action_runtime;
