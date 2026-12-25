//! Recursive transaction action-tree analysis (spec §4.4 + §8.6 step 1),
//! ported from old protocol/src/level.rs: `topology_facts` is THE single
//! protocol-owned walk of scope / min-tx-type / flags / AST depth / top-rule
//! plus the single TEX segment rule. The execute path gates on the first
//! finding; the SDK (batch 4) reports the full list.
//!
//! ## Per-instance facts
//!
//! The walk reads the per-instance `kind()` / `scope()` / `min_tx_type()`
//! accessors straight off [`ActionConf`] (spec §4.2 table): the trait
//! defaults return the consts, and the macro-generated leaf enum overrides
//! them with static match forwards (no inherent copies — inherent methods
//! would shadow the trait methods).

use base::action::{ActScope, ActionConf, ExecFrom, TopRule};

#[cfg(feature = "execute")]
use sys::Rerr;
#[cfg(feature = "execute")]
use sys::errf;

/// TEX wire kinds that form the contiguous top-level segment
/// (`TexCellExecute` 22, `TexCellRepeat` 23).
pub const TEX_SEGMENT_KINDS: [u16; 2] = [22, 23];

fn is_guard_scope(scope: ActScope) -> bool {
    scope.is_guard()
}

#[derive(Default)]
struct Stats {
    findings: Vec<String>,
    action_notes: Vec<(usize, String)>,
    top_count: usize,
    /// Top-level kind → occurrence count. Kind spaces are small; a `Vec`
    /// with linear lookup keeps the hash-table machinery out.
    top_kinds: Vec<(u16, usize)>,
    top_guards: usize,
    terminal_non_guards: usize,
    terminal_guards: bool,
}

/// Protocol topology findings for one transaction body. Empty `findings`
/// means the action tree is well-formed under the given flags/depth cap.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TopologyFacts {
    /// Well-formedness findings in walk order.
    pub findings: Vec<String>,
    /// Top-level action index → the finding recorded while visiting that
    /// node (scope / min-tx-type / flags); the SDK marks per-action
    /// `protocol_valid`.
    pub action_notes: Vec<(usize, String)>,
}

/// One node of the tree walk (old `visit`): scope, min tx type, flags,
/// top-level statistics, terminal classification, then the recursive
/// `nested()` traversal with the depth sum.
fn visit<A: ActionConf>(
    tx_type: u8,
    act: &A,
    from: ExecFrom,
    depth: usize,
    flags: Option<u64>,
    max_depth: usize,
    top_index: Option<usize>,
    stats: &mut Stats,
) {
    let scope = act.scope();
    if !scope.allows(from) {
        let text = format!(
            "action node invalid: action {} with scope {:?} not allowed from {}",
            act.kind(),
            scope,
            from
        );
        stats.findings.push(text.clone());
        if let Some(index) = top_index {
            stats.action_notes.push((index, text));
        }
        return;
    }
    let min_tx_type = act.min_tx_type();
    if tx_type < min_tx_type {
        let text = format!(
            "action node invalid: action {} requires tx type >= {} but current tx type is {}",
            act.kind(),
            min_tx_type,
            tx_type
        );
        stats.findings.push(text.clone());
        if let Some(index) = top_index {
            stats.action_notes.push((index, text));
        }
        return;
    }
    let flags_missing = match flags {
        Some(f) => act.required_flags() & !f != 0,
        None => false,
    };
    if flags_missing {
        let text = format!("action kind {} not activated", act.kind());
        stats.findings.push(text.clone());
        if let Some(index) = top_index {
            stats.action_notes.push((index, text));
        }
        return;
    }
    if from == ExecFrom::Top {
        stats.top_count += 1;
        match stats.top_kinds.iter_mut().find(|(kind, _)| *kind == act.kind()) {
            Some((_, count)) => *count += 1,
            None => stats.top_kinds.push((act.kind(), 1)),
        }
        if is_guard_scope(scope) {
            stats.top_guards += 1;
        }
    }
    let Some(nested) = act.nested() else {
        if is_guard_scope(scope) {
            stats.terminal_guards = true;
        } else {
            stats.terminal_non_guards += 1;
        }
        return;
    };
    let next_depth = match depth.checked_add(nested.depth_inc) {
        Some(d) => d,
        None => {
            stats.findings.push("ast tree depth overflow".to_owned());
            return;
        }
    };
    if next_depth > max_depth {
        stats.findings.push(format!("ast tree depth {} exceeded max {}", next_depth, max_depth));
        return;
    }
    for sub in nested.flatten() {
        visit(tx_type, sub, ExecFrom::Ast, next_depth, flags, max_depth, None, stats);
    }
}

/// The per-instance top rules (old `check_top_rule`), evaluated after the
/// walk against the per-kind statistics.
fn check_top_rule<A: ActionConf>(act: &A, stats: &mut Stats) {
    let kind = act.kind();
    match act.scope().top_rule() {
        Some(TopRule::Only) if stats.top_count != 1 => {
            stats.findings.push(format!(
                "tx topology invalid: action {} must be the only top action",
                kind
            ));
        }
        Some(TopRule::OnlyCanWithGuard)
            if stats.top_count != stats.top_guards + 1 || stats.terminal_non_guards != 1 =>
        {
            stats.findings.push(format!(
                "tx topology invalid: action {} can only combine with guard actions",
                kind
            ));
        }
        Some(TopRule::Unique)
            if stats
                .top_kinds
                .iter()
                .find(|(k, _)| *k == kind)
                .map(|(_, count)| *count)
                .unwrap_or(0)
                != 1 =>
        {
            stats.findings.push(format!(
                "tx topology invalid: action {} must be unique in tx",
                kind
            ));
        }
        _ => {}
    }
}

/// One contiguous run of top-level TEX actions (kinds 22 and 23, mixable).
/// Actions before and after that run are legal. A second run is not:
/// settlement still runs once (old `check_tex_segment`).
fn check_tex_segment<A: ActionConf>(actions: &[A], stats: &mut Stats) {
    let mut phase = 0u8;
    for (index, act) in actions.iter().enumerate() {
        let is_tex = TEX_SEGMENT_KINDS.contains(&act.kind());
        match (phase, is_tex) {
            (0, true) => phase = 1,
            (1, false) => phase = 2,
            (2, true) => {
                let text = format!(
                    "tx topology invalid: TEX cell actions must form one contiguous segment; action {} at index {index} opens a second segment",
                    act.kind()
                );
                stats.findings.push(text.clone());
                stats.action_notes.push((index, text));
            }
            _ => {}
        }
    }
}

/// Analyse the action tree without gating. `flags = None` skips the
/// activation-flag check (the SDK inspect context has no consensus flags).
pub fn topology_facts<A: ActionConf>(
    tx_type: u8,
    actions: &[A],
    flags: Option<u64>,
    max_depth: usize,
    max_actions: usize,
) -> TopologyFacts {
    let mut stats = Stats::default();
    if actions.is_empty() || actions.len() > max_actions {
        stats.findings.push(format!("action length {} is invalid", actions.len()));
        return TopologyFacts { findings: stats.findings, action_notes: stats.action_notes };
    }
    for (index, act) in actions.iter().enumerate() {
        visit(tx_type, act, ExecFrom::Top, 0, flags, max_depth, Some(index), &mut stats);
    }
    if stats.terminal_guards && stats.terminal_non_guards == 0 {
        stats.findings.push("tx topology invalid: tx actions cannot be all GUARD".to_owned());
    }
    for act in actions {
        check_top_rule(act, &mut stats);
    }
    check_tex_segment(actions, &mut stats);
    TopologyFacts { findings: stats.findings, action_notes: stats.action_notes }
}

/// Execute-path gate (old `precheck_tx_actions`): the first finding fails
/// the whole transaction.
#[cfg(feature = "execute")]
pub fn precheck_tx_actions<A: ActionConf>(
    tx_type: u8,
    actions: &[A],
    flags: u64,
    max_depth: usize,
    max_actions: usize,
) -> Rerr {
    let facts = topology_facts(tx_type, actions, Some(flags), max_depth, max_actions);
    if let Some(first) = facts.findings.first() {
        return Err(errf!("{}", first));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The TEX segment kinds are the wire kinds 22 and 23.
    #[test]
    fn tex_segment_kinds() {
        assert_eq!(TEX_SEGMENT_KINDS, [22, 23]);
    }

    /// The entry-point shapes on a minimal adapter implementation (the full
    /// enum-level rules — guard counting, top rules, TEX segment, depth —
    /// run through the baseline_types! enum in the exec tests).
    #[test]
    fn entry_point_shapes() {
        struct Leaf {
            kind: u16,
            scope: ActScope,
            min_tx_type: u8,
            required_flags: u64,
        }
        impl base::ActionWire for Leaf {
            const NAME: &'static str = "leaf";
        }
        impl field::Encode for Leaf {
            fn size(&self) -> usize {
                0
            }
            fn encode_to(&self, _out: &mut Vec<u8>) {}
        }
        impl field::Decode for Leaf {
            fn decode(_buf: &[u8]) -> sys::Ret<(Self, usize)> {
                unreachable!()
            }
        }
        impl ActionConf for Leaf {
            const KIND: u16 = 0;
            const SCOPE: ActScope = ActScope::TOP;
            const MIN_TX_TYPE: u8 = 1;
            fn required_flags(&self) -> u64 {
                self.required_flags
            }
            // Per-instance overrides (spec 4.2): the leaf carries its own
            // facts instead of the fail-closed consts.
            fn kind(&self) -> u16 {
                self.kind
            }
            fn scope(&self) -> ActScope {
                self.scope
            }
            fn min_tx_type(&self) -> u8 {
                self.min_tx_type
            }
        }

        let top = Leaf { kind: 1, scope: ActScope::TOP, min_tx_type: 2, required_flags: 0 };
        let facts = topology_facts(2, &[top], None, 6, 200);
        assert!(facts.findings.is_empty(), "{:?}", facts.findings);

        // CALL_ONLY at top is a finding (old test).
        let call_only = Leaf { kind: 0x0701, scope: ActScope::CALL_ONLY, min_tx_type: 3, required_flags: 0 };
        let facts = topology_facts(3, &[call_only], None, 6, 200);
        assert!(
            facts.findings.iter().any(|f| f.contains("not allowed from")),
            "{:?}",
            facts.findings
        );

        // Empty and oversized action lists are findings.
        let facts = topology_facts::<Leaf>(2, &[], None, 6, 200);
        assert_eq!(facts.findings, vec!["action length 0 is invalid"]);
        let facts = topology_facts::<Leaf>(2, &[], None, 6, 0);
        assert_eq!(facts.findings, vec!["action length 0 is invalid"]);
    }
}
