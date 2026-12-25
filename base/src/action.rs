//! Action model (CORE-TYPES spec §4.1/§4.4/§8.8): the four-layer trait set,
//! execution origins, the scope/top-rule matrix, the declared transfer
//! intent, the narrow hook list and THE single judgment copy `judge_hooks`
//! (D17/D18).
//!
//! There is NO `dyn Action`, NO `as_any`, NO decode-function registry and NO
//! boxed action anywhere: the leaf's macro-generated `Action` enum is the
//! only closed set, and generic code uses these traits as bounds.

use field::{Address, Amount, AssetAmt, DiamondNameListMax200, Satoshi};
use sys::{codes, errc, Rerr, Ret};

#[cfg(feature = "execute")]
use crate::ledger::Ledger;

/// The endpoint reference of a declared transfer (old skeleton's
/// `AddrRef`): an inline address or a tx-table index. Re-exported so
/// generic code names `base::action::AddrOrPtr` (the old `runtime::AddrOrPtr`
/// spelling keeps resolving for readers).
pub use field::AddrOrPtr;

/// Where an action may run from (spec §4.4). There are exactly three
/// origins on mainnet; the dev-chain `Genesis` origin of the skeleton is
/// gone (genesis application is the prelude path, not an action origin).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ExecFrom {
    /// Top-level transaction action.
    #[default]
    Top,
    /// AST sub-block execution.
    Ast,
    /// Contract/host-call path.
    Call,
}

impl ExecFrom {
    /// Stable name used in error messages (legacy shape: TOP/AST/CALL).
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

/// Top-level placement rule of one action kind (spec §4.4). Checked by the
/// transaction precheck (protocol); any violated rule fails the whole tx.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TopRule {
    /// No extra top-level constraint.
    #[default]
    None,
    /// Must be the ONLY top-level action of the transaction.
    Only,
    /// Top action count = guard count + 1, with exactly one terminal
    /// non-guard action.
    OnlyCanWithGuard,
    /// The same kind appears at top level exactly once.
    Unique,
}

/// Kind class of a scope. Guard scopes additionally take part in the
/// `OnlyCanWithGuard` counting and the "not all guards" rule; call scopes
/// run on the contract/host-call path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ScopeKind {
    #[default]
    Top,
    Ast,
    Guard,
    Call,
}

/// Scope of an action: kind class, top rule, whether it may appear as an
/// AST sub-action and whether it may be called by a contract (spec §4.4).
/// The nine constants below are the entire legal space; every action names
/// exactly one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ActScope {
    kind: ScopeKind,
    /// Top-level rule. `None` (absent) = may NOT appear at top level
    /// (`CALL_ONLY`); `Some(rule)` = the rule applies at top level.
    pub top: Option<TopRule>,
    /// May be executed as an AST sub-action.
    pub allow_ast: bool,
    /// May be executed from the contract/host-call path.
    pub allow_call: bool,
}

impl Default for ActScope {
    fn default() -> Self {
        Self::TOP
    }
}

impl ActScope {
    /// Top-level action without further rules; not an AST child, not
    /// callable.
    pub const TOP: Self = Self {
        kind: ScopeKind::Top,
        top: Some(TopRule::None),
        allow_ast: false,
        allow_call: false,
    };
    /// Must be the only top-level action (e.g. whole-tx effects).
    pub const TOP_ONLY: Self = Self {
        kind: ScopeKind::Top,
        top: Some(TopRule::Only),
        allow_ast: false,
        allow_call: false,
    };
    /// Top only, may be accompanied by guard actions.
    pub const TOP_ONLY_CAN_WITH_GUARD: Self = Self {
        kind: ScopeKind::Top,
        top: Some(TopRule::OnlyCanWithGuard),
        allow_ast: false,
        allow_call: false,
    };
    /// Top only, at most one instance of this kind per transaction
    /// (e.g. `AssetCreate`).
    pub const TOP_UNIQUE: Self = Self {
        kind: ScopeKind::Top,
        top: Some(TopRule::Unique),
        allow_ast: false,
        allow_call: false,
    };
    /// AST sub-action; may also run at top level (structural VM entry
    /// actions such as `ContractMainCall`), never from a contract call.
    pub const AST: Self = Self {
        kind: ScopeKind::Ast,
        top: Some(TopRule::None),
        allow_ast: true,
        allow_call: false,
    };
    /// Guard action: fills the guard slots beside a
    /// `TOP_ONLY_CAN_WITH_GUARD` action; may run at top level or as an AST
    /// child, never from a contract call.
    pub const GUARD: Self = Self {
        kind: ScopeKind::Guard,
        top: Some(TopRule::None),
        allow_ast: true,
        allow_call: false,
    };
    /// Top-only guard companion; at most one of this kind
    /// (e.g. `RequiredSigners`).
    pub const TOP_GUARD_UNIQUE: Self = Self {
        kind: ScopeKind::Guard,
        top: Some(TopRule::Unique),
        allow_ast: false,
        allow_call: false,
    };
    /// Contract-callable action; may also run at top level and as an AST
    /// child.
    pub const CALL: Self = Self {
        kind: ScopeKind::Call,
        top: Some(TopRule::None),
        allow_ast: true,
        allow_call: true,
    };
    /// Contract-callable ONLY: no top-level placement, no AST child.
    pub const CALL_ONLY: Self = Self {
        kind: ScopeKind::Call,
        top: None,
        allow_ast: false,
        allow_call: true,
    };

    /// Admission matrix (spec §4.4): `Top` requires a top rule to exist,
    /// `Ast`/`Call` read the respective allow bits.
    pub fn allows(&self, from: ExecFrom) -> bool {
        match from {
            ExecFrom::Top => self.top.is_some(),
            ExecFrom::Ast => self.allow_ast,
            ExecFrom::Call => self.allow_call,
        }
    }

    /// True for guard scopes (`GUARD`, `TOP_GUARD_UNIQUE`).
    pub const fn is_guard(self) -> bool {
        matches!(self.kind, ScopeKind::Guard)
    }

    /// The top-level rule, if the action may appear at top level at all.
    pub fn top_rule(&self) -> Option<TopRule> {
        self.top
    }
}

/// Expanded shape of a repeat action (`TexCellRepeat`): how many repeats it
/// contributes and how many state cells it touches. Protocol precheck and
/// gas budgeting read this through [`ActionConf::repeat_expand`] instead of
/// downcasting to the concrete action type (spec §8.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepeatShape {
    /// Number of repeats the action expands to.
    pub repeats: u32,
    /// Number of cells (state slots) per the action's declaration.
    pub cells: u32,
}

/// Domain-typed value moved by a declared transfer (spec §4.1). VM
/// Permit/Payable ABI encodes this at the hook boundary; execute applies it
/// via ledger primitives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferAsset {
    /// HAC value.
    Hac(Amount),
    /// Channel/satoshi value.
    Sat(Satoshi),
    /// A list of up to 200 named diamonds.
    Diamond(DiamondNameListMax200),
    /// A (serial, amount) asset bucket.
    Asset(AssetAmt),
}

/// Declared value-flow of an action (spec §4.1). `None` endpoints mean the
/// tx main address; `Some` endpoints are `AddrOrPtr` references resolved
/// against the tx address table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferIntent {
    /// Sender endpoint (`None` = tx main).
    pub from: Option<AddrOrPtr>,
    /// Receiver endpoint (`None` = tx main).
    pub to: Option<AddrOrPtr>,
    /// Asset moved by the action.
    pub asset: TransferAsset,
}

impl TransferIntent {
    /// Single endpoint rule: `None` is `main`, `Some` is handed to
    /// `resolve`. Execute wraps this as resolve-through-the-context; the
    /// offline scan passes the tx address list. Ledger apply and
    /// Permit/Payable routing must not reimplement this match.
    pub fn resolve_with(
        &self,
        main: Address,
        resolve: impl Fn(&AddrOrPtr) -> Ret<Address>,
    ) -> Ret<(Address, Address)> {
        let from = match &self.from {
            Some(ptr) => resolve(ptr)?,
            None => main,
        };
        let to = match &self.to {
            Some(ptr) => resolve(ptr)?,
            None => main,
        };
        Ok((from, to))
    }

    /// Execute-path wrapper: resolve both endpoints against the tx main and
    /// the tx address table (spec §4.1: `None` = tx main).
    #[cfg(feature = "execute")]
    pub fn resolve_endpoints(&self, ctx: &dyn Ledger) -> Ret<(Address, Address)> {
        let env = ctx.env();
        let main = env.tx.main;
        let addrs = env.tx.addrs.clone();
        self.resolve_with(main, |ptr| resolve_ptr(ptr, &addrs))
    }
}

/// Resolve one `AddrOrPtr` against the tx address table. `Addr` passes
/// through; `Ptr` indexes the table and an out-of-range index is a
/// `not_found` error.
pub fn resolve_ptr(ptr: &AddrOrPtr, addrs: &[Address]) -> Ret<Address> {
    ptr.real(addrs).map_err(|_| {
        let idx = match ptr {
            AddrOrPtr::Ptr(i) => *i,
            AddrOrPtr::Addr(_) => 0,
        };
        errc(
            codes::NOT_FOUND,
            format!("addr ptr index {} out of range", idx),
        )
    })
}

/// Offline resolution of an intent against a transaction's main address and
/// address table, without a ledger (used by tests and host bridges).
pub fn intent_against(
    intent: &TransferIntent,
    main: &Address,
    addrs: &[Address],
) -> Ret<(Address, Address)> {
    intent.resolve_with(*main, |ptr| resolve_ptr(ptr, addrs))
}

/// One resolved transfer inside the hook list: concrete endpoints plus the
/// typed asset (spec §4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedTransfer {
    /// Sender (already resolved to a concrete address).
    pub from: Address,
    /// Receiver (already resolved to a concrete address).
    pub to: Address,
    /// Typed asset moved.
    pub asset: TransferAsset,
    /// Ext-A kind of the action that moved the asset (old
    /// `TransferRouting::action_kind`). The contract Permit/Payable argvs do
    /// not read it; the P2SH authorize hook passes it as its second
    /// parameter (old `run_p2sh_entry`). Producers that cannot know the
    /// kind leave 0 (E-T5b deviation note: the engine wiring sets it when
    /// the leaf host table resolves routing).
    pub action_kind: u16,
}

/// The narrow hook list returned by successful actions (D17/D18). It is NOT
/// a port entry enum: hooks can never deploy or main-call, and the judgment
/// reads only address versions, never action-written state.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HookList {
    /// Transfers whose sender is a contract or scriptmh (authorize hooks).
    pub authorize: Vec<ResolvedTransfer>,
    /// Transfers whose receiver is a contract (receive hooks).
    pub receive: Vec<ResolvedTransfer>,
}

impl HookList {
    /// An empty list.
    pub fn empty() -> Self {
        HookList {
            authorize: Vec::new(),
            receive: Vec::new(),
        }
    }

    /// True when neither list has entries.
    pub fn is_empty(&self) -> bool {
        self.authorize.is_empty() && self.receive.is_empty()
    }

    /// Stamp the producing action's kind onto every transfer item (the
    /// mainnet P2SH authorize ABI carries it as the U16 action_kind
    /// argument; old `resolve_transfer_routing` read `action.kind()`).
    pub fn set_action_kind(&mut self, kind: u16) {
        for item in &mut self.authorize {
            item.action_kind = kind;
        }
        for item in &mut self.receive {
            item.action_kind = kind;
        }
    }
}

/// Nested control-flow children of an action (spec §4.1). `depth_inc` is
/// the protocol AST-depth cost (`AstSelect` = 1, `AstIf` = 2); `branches`
/// preserves review-path grouping. `A` is the concrete leaf enum `Action`.
#[derive(Clone)]
pub struct NestedActions<'a, A> {
    /// AST-depth cost of entering this container.
    pub depth_inc: usize,
    /// Child groups (if/else branches, flat for select).
    pub branches: Vec<Vec<&'a A>>,
}

impl<'a, A> NestedActions<'a, A> {
    /// All children in review order.
    pub fn flatten(&self) -> Vec<&'a A> {
        self.branches.iter().flatten().copied().collect()
    }
}

/// Wire layer of the four-trait set (spec §4.1). Wire bytes carry the u16
/// BE `KIND` prefix: `Encode` writes it first and `Decode` reads and
/// validates it. The macro generates the kind-prefix glue; single action
/// types keep their own field codecs.
pub trait ActionWire: field::Encode + field::Decode + Send + Sync {
    /// Canonical SDK-facing name (macro: snake_case of the type name unless
    /// overridden).
    const NAME: &'static str;
    /// Decode from `cur`. `depth` is the number of containers already
    /// entered; the default implementation ignores it. Only the AST
    /// containers override it (spec §4.3: `depth >= 64` is invalid_format,
    /// `AstSelect` occupies 1 level, `AstIf` 2).
    fn decode_in(cur: &mut field::Cursor, depth: u8) -> Ret<Self> {
        let _ = depth;
        cur.read::<Self>()
    }
    /// Per-instance name accessor (spec §4.2 table). Default: the const.
    /// The macro-generated leaf enum overrides this with a static match
    /// forward; NO inherent copy may exist (it would shadow this method and
    /// trap generic callers).
    fn name(&self) -> &'static str {
        Self::NAME
    }
}

/// Configuration layer (spec §4.1 + §8.8): placement facts and the
/// declared-content readers the protocol layer walks instead of
/// downcasting. Attribute-macro generated except for the handwritten
/// `declared_intent` / `req_sign` / `execute` bodies.
pub trait ActionConf: ActionWire {
    /// Registry kind key (wire prefix, central-list key).
    const KIND: u16;
    /// Static consensus placement scope.
    const SCOPE: ActScope;
    /// Minimum tx format type that may carry this action.
    const MIN_TX_TYPE: u8;
    /// Declared value flow; `None` = the action declares no transfer, so no
    /// Permit/Payable hook fires (D17/D18).
    fn declared_intent(&self) -> Option<TransferIntent> {
        None
    }
    /// Required signers. `addrs` is the tx address table used to resolve
    /// `Ptr` endpoints; the default declares no extra signer.
    fn req_sign(&self, addrs: &[Address]) -> Ret<Vec<Address>> {
        let _ = addrs;
        Ok(Vec::new())
    }
    /// `extra9` actions pay `gas x 9` instead of `gas` in type-3
    /// settlement (spec §8.4).
    fn extra9(&self) -> bool {
        false
    }
    /// Reserved activation switches; currently always 0. Admission checks
    /// the subset against the consensus flags (spec §8.2 check 3).
    fn required_flags(&self) -> u64 {
        0
    }
    /// Nested control-flow children. Only the leaf `Action` enum and the
    /// two AST containers return `Some` (macro-generated).
    fn nested(&self) -> Option<NestedActions<'_, Self>> {
        None
    }

    // ---- per-instance accessors (spec §4.2 table) ----
    // Defaults read the consts; the macro-generated leaf enum overrides all
    // three with static match forwards. NO inherent copies on the enum
    // (inherent methods shadow trait methods — the shadowing trap).

    /// Wire kind of this instance.
    fn kind(&self) -> u16 {
        Self::KIND
    }
    /// Scope of this instance.
    fn scope(&self) -> ActScope {
        Self::SCOPE
    }
    /// Minimum tx type of this instance.
    fn min_tx_type(&self) -> u8 {
        Self::MIN_TX_TYPE
    }

    // ---- spec §8.8 downcast replacements (no as_any, no dyn) ----
    // These read INSTANCE payload data (the old downcast points read the
    // concrete action's fields), so they take `&self`.

    /// Repeat expansion (`TexCellRepeat` shape) for precheck and gas
    /// budgeting. Default: not a repeat action.
    fn repeat_expand(&self) -> Option<RepeatShape> {
        None
    }
    /// Declared extra signers (`RequiredSigners` content) for the type-3
    /// deterministic signer set. `addrs` is the transaction address table,
    /// so `AddrOrPtr` entries resolve exactly like the old
    /// `validate_against(&addrs)`. Default: no extra signers.
    fn extra_signers(&self, addrs: &[Address]) -> Ret<Vec<Address>> {
        let _ = addrs;
        Ok(Vec::new())
    }
    /// Sibling-readable message content (`Message` action). Default: no
    /// message.
    fn message_bytes(&self) -> Option<&[u8]> {
        None
    }
    /// Sibling-readable blob content (`Blob` action). Default: no blob.
    fn blob_bytes(&self) -> Option<&[u8]> {
        None
    }
    /// Evaluate a `ChainAllow` action against the given chain ID.
    /// Other actions return `None`.
    fn chain_id_guard(&self, _chain_id: u32) -> Option<Rerr> {
        None
    }
}

/// Describe layer (spec §4.1 + §10): SDK/API view. `description`/`to_json`
/// are dead-code-eliminated when nothing calls them. `from_json` follows
/// spec §10 (lenient input, strict output; `depth` as in `decode_in`).
pub trait ActionDescribe: ActionConf {
    /// Human-readable description.
    fn description(&self) -> String;
    /// Static wire schema, when the action declares one.
    fn schema(&self) -> Option<&'static field::ActionSchema>;
    /// Write this action's JSON into `out` (strict output form).
    fn to_json(&self, out: &mut field::Json);
    /// Parse from JSON. `depth` has the same meaning as in
    /// [`ActionWire::decode_in`].
    fn from_json(json: &str, depth: u8) -> Ret<Self>;
}

/// Output of a successful action execution (spec §4.1). `gas` is the
/// quantity the CALLER settles (default = the instance's encoded size; the
/// attribute macro generates that default), `ret` is the action's own
/// return bytes (host-call answer), `hooks` is the D17 narrow list.
#[cfg(feature = "execute")]
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ActOut {
    /// Gas handed to the caller for settlement (encoded size by default;
    /// 0 for AST containers and pre-charged `TexCellRepeat`).
    pub gas: u32,
    /// Return bytes of the action (host-call bridge wraps them with the
    /// catalog row's type tag).
    pub ret: Vec<u8>,
    /// Narrow hook list the dispatcher (or interpreter) must consume in
    /// order: authorize items first, then receive items.
    pub hooks: HookList,
}

#[cfg(feature = "execute")]
impl ActOut {
    /// Empty output: zero gas, no return bytes, no hooks.
    pub fn none() -> Self {
        ActOut {
            gas: 0,
            ret: Vec::new(),
            hooks: HookList::empty(),
        }
    }

    /// Output with only the hook list (the common ledger-action shape: gas
    /// defaults to the encoded size at the call site).
    pub fn with_hooks(hooks: HookList) -> Self {
        ActOut {
            gas: 0,
            ret: Vec::new(),
            hooks,
        }
    }
}

/// Execution layer (spec §4.1). Host calls use the ledger-only execute
/// method and return any hooks for the interpreter. Action dispatch uses
/// `execute_in` so VM actions and AST containers can use the session.

#[cfg(feature = "execute")]
pub trait ActionExec: ActionConf {
    /// Execute against the ledger.
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut>;

    /// Top-level execution. Default: [`Self::execute`] on the session
    /// ledger.
    fn execute_in(&self, session: &mut crate::exec_session::ExecSession<'_, '_>) -> Ret<ActOut> {
        self.execute(session.ledger_mut())
    }
}

/// THE single judgment copy (D17/D18/D25) — feature `execute`.
///
/// Resolves the intent endpoints (`None` = tx main) through the context,
/// then reads address VERSIONS only: a contract or scriptmh `from` yields
/// an authorize item (D25 amendment: scriptmh addresses authorize through
/// their P2SH witness), a contract `to` yields a receive item, neither
/// yields an empty list. Never reads action-written state and never touches
/// the VM. Called by action impls; the result is consumed by the dispatcher
/// (top path) and by the interpreter (in-machine path). A `None` intent
/// declares no transfer, hence an empty list.
#[cfg(feature = "execute")]
pub fn judge_hooks(intent: Option<&TransferIntent>, ctx: &dyn Ledger) -> Ret<HookList> {
    let intent = match intent {
        None => return Ok(HookList::empty()),
        Some(i) => i,
    };
    let env = ctx.env();
    let addrs = env.tx.addrs.clone();
    let from = match &intent.from {
        Some(p) => resolve_ptr(p, &addrs)?,
        None => env.tx.main,
    };
    let to = match &intent.to {
        Some(p) => resolve_ptr(p, &addrs)?,
        None => env.tx.main,
    };
    let mut hooks = HookList::empty();
    let item = ResolvedTransfer {
        from,
        to,
        asset: intent.asset.clone(),
        action_kind: 0,
    };
    if from.is_contract() || from.is_scriptmh() {
        hooks.authorize.push(item.clone());
    }
    if to.is_contract() {
        hooks.receive.push(item);
    }
    Ok(hooks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{contract, privkey};

    /// Scope admission matrix over the nine constants x three origins,
    /// matching the spec §4.4 table exactly.
    #[test]
    fn scope_matrix_nine_constants_three_origins() {
        let cases = [
            (ActScope::TOP, true, false, false),
            (ActScope::TOP_ONLY, true, false, false),
            (ActScope::TOP_ONLY_CAN_WITH_GUARD, true, false, false),
            (ActScope::TOP_UNIQUE, true, false, false),
            (ActScope::AST, true, true, false),
            (ActScope::GUARD, true, true, false),
            (ActScope::TOP_GUARD_UNIQUE, true, false, false),
            (ActScope::CALL, true, true, true),
            (ActScope::CALL_ONLY, false, false, true),
        ];
        for (scope, top, ast, call) in cases {
            assert_eq!(scope.allows(ExecFrom::Top), top, "scope {:?} Top", scope);
            assert_eq!(scope.allows(ExecFrom::Ast), ast, "scope {:?} Ast", scope);
            assert_eq!(scope.allows(ExecFrom::Call), call, "scope {:?} Call", scope);
        }
    }

    /// Guard classification and the top-rule accessor.
    #[test]
    fn guard_and_top_rules() {
        assert_ne!(ActScope::AST, ActScope::GUARD);
        assert!(!ActScope::AST.is_guard());
        assert!(ActScope::GUARD.is_guard());
        assert!(ActScope::TOP_GUARD_UNIQUE.is_guard());
        assert_eq!(ActScope::TOP_ONLY.top_rule(), Some(TopRule::Only));
        assert_eq!(
            ActScope::TOP_ONLY_CAN_WITH_GUARD.top_rule(),
            Some(TopRule::OnlyCanWithGuard)
        );
        assert_eq!(ActScope::TOP_UNIQUE.top_rule(), Some(TopRule::Unique));
        assert_eq!(ActScope::CALL_ONLY.top_rule(), None);
        assert_eq!(ActScope::default(), ActScope::TOP);
    }

    /// ExecFrom names stay stable (error message contract).
    #[test]
    fn exec_from_names() {
        assert_eq!(ExecFrom::Top.name(), "TOP");
        assert_eq!(ExecFrom::Call.name(), "CALL");
        assert_eq!(ExecFrom::Ast.name(), "AST");
        assert_eq!(ExecFrom::Top.to_string(), "TOP");
    }

    /// Pointer resolution: Addr passes through, Ptr indexes the tx address
    /// table, out-of-range is a not_found error.
    #[test]
    fn ptr_resolution() {
        let table = vec![contract(2), privkey(3)];
        assert_eq!(
            resolve_ptr(&AddrOrPtr::Addr(contract(9)), &table).unwrap(),
            contract(9)
        );
        assert_eq!(
            resolve_ptr(&AddrOrPtr::from_ptr(0), &table).unwrap(),
            contract(2)
        );
        assert_eq!(
            resolve_ptr(&AddrOrPtr::from_ptr(1), &table).unwrap(),
            privkey(3)
        );
        let e = resolve_ptr(&AddrOrPtr::from_ptr(5), &table).unwrap_err();
        assert!(e.is(codes::NOT_FOUND));
    }

    /// Intent endpoints: None falls back to main, Some resolves against the
    /// table, mixed sides resolve independently.
    #[test]
    fn intent_endpoint_resolution() {
        let main = privkey(1);
        let a = contract(2);
        let b = privkey(3);
        let intent_of = |from: Option<AddrOrPtr>, to: Option<AddrOrPtr>| TransferIntent {
            from,
            to,
            asset: TransferAsset::Hac(Amount::mei(1)),
        };

        let (f, t) = intent_of(None, None)
            .resolve_with(main, |_| Err(errc(codes::NOT_FOUND, "should not resolve")))
            .unwrap();
        assert_eq!((f, t), (main, main));

        let (f, t) = intent_of(Some(AddrOrPtr::Addr(a)), Some(AddrOrPtr::Addr(b)))
            .resolve_with(main, |p| resolve_ptr(p, &[]))
            .unwrap();
        assert_eq!((f, t), (a, b));

        let table = vec![a];
        let (f, t) = intent_of(Some(AddrOrPtr::from_ptr(0)), None)
            .resolve_with(main, |p| resolve_ptr(p, &table))
            .unwrap();
        assert_eq!((f, t), (a, main));

        // intent_against mirrors resolve_with offline.
        let (f, t) =
            intent_against(&intent_of(None, Some(AddrOrPtr::Addr(b))), &main, &table).unwrap();
        assert_eq!((f, t), (main, b));
    }

    /// HookList helpers.
    #[test]
    fn hook_list_helpers() {
        let empty = HookList::empty();
        assert!(empty.is_empty());
        let item = ResolvedTransfer {
            from: privkey(1),
            to: contract(2),
            asset: TransferAsset::Sat(Satoshi::from(5)),
            action_kind: 0,
        };
        let mut hl = HookList::empty();
        hl.receive.push(item);
        assert!(!hl.is_empty());
        assert_ne!(hl, empty);
    }

    /// RepeatShape carries the expansion numbers.
    #[test]
    fn repeat_shape_shape() {
        let shape = RepeatShape {
            repeats: 200,
            cells: 4,
        };
        assert_eq!(shape.repeats, 200);
        assert_eq!(shape.cells, 4);
    }
}

/// Judgment tests for the D25 scriptmh authorize rule (feature `execute`).
#[cfg(all(test, feature = "execute"))]
mod judge_scriptmh_tests {
    use super::*;
    use crate::context::TestContext;
    use crate::testutil::{contract, privkey, scriptmh};

    fn hac(v: u64) -> TransferAsset {
        TransferAsset::Hac(Amount::zhu(v))
    }

    /// Authorize fires for contract OR scriptmh senders; receive fires only
    /// for contract receivers (a scriptmh `to` produces no receive item).
    #[test]
    fn scriptmh_authorize_and_contract_only_receive() {
        let mut ctx = TestContext::new();
        ctx.env.tx.main = privkey(1);

        // scriptmh -> privkey: authorize only.
        let i = TransferIntent {
            from: Some(AddrOrPtr::Addr(scriptmh(2))),
            to: Some(AddrOrPtr::Addr(privkey(3))),
            asset: hac(5),
        };
        let hl = judge_hooks(Some(&i), &ctx).unwrap();
        assert_eq!(hl.authorize.len(), 1);
        assert_eq!(hl.authorize[0].from, scriptmh(2));
        assert_eq!(hl.authorize[0].asset, hac(5));
        assert!(hl.receive.is_empty());

        // scriptmh -> contract: both authorize and receive.
        let i = TransferIntent {
            from: Some(AddrOrPtr::Addr(scriptmh(2))),
            to: Some(AddrOrPtr::Addr(contract(4))),
            asset: hac(6),
        };
        let hl = judge_hooks(Some(&i), &ctx).unwrap();
        assert_eq!(hl.authorize.len(), 1);
        assert_eq!(hl.receive.len(), 1);
        assert_eq!(hl.receive[0].to, contract(4));

        // privkey -> scriptmh: receive side is unchanged (contract only).
        let i = TransferIntent {
            from: Some(AddrOrPtr::Addr(privkey(1))),
            to: Some(AddrOrPtr::Addr(scriptmh(5))),
            asset: hac(7),
        };
        let hl = judge_hooks(Some(&i), &ctx).unwrap();
        assert!(hl.is_empty());
    }

    /// Idx (Ptr) endpoints resolve through the tx address table; None
    /// endpoints fall back to the tx main.
    #[test]
    fn judge_resolves_ptr_and_main_endpoints() {
        let mut ctx = TestContext::new();
        ctx.env.tx.main = privkey(1);
        ctx.env.tx.addrs = vec![contract(6)];

        let i = TransferIntent {
            from: None,
            to: Some(AddrOrPtr::from_ptr(0)),
            asset: hac(2),
        };
        let hl = judge_hooks(Some(&i), &ctx).unwrap();
        assert_eq!(
            hl.receive,
            vec![ResolvedTransfer {
                from: privkey(1),
                to: contract(6),
                asset: hac(2),
                action_kind: 0,
            }]
        );
        assert!(hl.authorize.is_empty());

        // Out-of-range pointer is an error, not an empty list.
        let i = TransferIntent {
            from: Some(AddrOrPtr::from_ptr(3)),
            to: None,
            asset: hac(1),
        };
        let e = judge_hooks(Some(&i), &ctx).unwrap_err();
        assert!(e.is(codes::NOT_FOUND));

        // No declared intent at all: empty.
        assert!(judge_hooks(None, &ctx).unwrap().is_empty());
    }
}
