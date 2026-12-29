//! Allowed execution origins and the shape of nested actions.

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
/// gas budgeting read this through [`super::ActionConf::repeat_expand`] instead of
/// downcasting to the concrete action type (spec §8.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepeatShape {
    /// Number of repeats the action expands to.
    pub repeats: u32,
    /// Number of cells (state slots) per the action's declaration.
    pub cells: u32,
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
