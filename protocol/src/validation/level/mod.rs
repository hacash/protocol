//! Walk a transaction's action tree before opening the ledger.
//!
//! `topology_facts` checks placement, transaction type, flags, nesting depth,
//! top-level restrictions and the single TEX segment rule. Read [`ActionConf`]
//! on each instance since a chain enum can contain many different kinds.

use base::action::{ActScope, ActionConf, ExecFrom, TopRule};

#[cfg(feature = "execute")]
use sys::errf;
#[cfg(feature = "execute")]
use sys::Rerr;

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
    /// Count the first valid top-level kind inline. Look up all kinds in
    /// encounter order, including when earlier actions failed validation.
    first_kind: Option<(u16, usize)>,
    more_kinds: Vec<(u16, usize)>,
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
        match stats
            .first_kind
            .iter_mut()
            .chain(&mut stats.more_kinds)
            .find(|(kind, _)| *kind == act.kind())
        {
            Some((_, count)) => *count += 1,
            None if stats.top_count == 1 => stats.first_kind = Some((act.kind(), 1)),
            None => stats.more_kinds.push((act.kind(), 1)),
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
        stats.findings.push(format!(
            "ast tree depth {} exceeded max {}",
            next_depth, max_depth
        ));
        return;
    }
    for sub in nested.flatten() {
        visit(
            tx_type,
            sub,
            ExecFrom::Ast,
            next_depth,
            flags,
            max_depth,
            None,
            stats,
        );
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
                .first_kind
                .iter()
                .chain(&stats.more_kinds)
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
        stats
            .findings
            .push(format!("action length {} is invalid", actions.len()));
        return TopologyFacts {
            findings: stats.findings,
            action_notes: stats.action_notes,
        };
    }
    for (index, act) in actions.iter().enumerate() {
        visit(
            tx_type,
            act,
            ExecFrom::Top,
            0,
            flags,
            max_depth,
            Some(index),
            &mut stats,
        );
    }
    if stats.terminal_guards && stats.terminal_non_guards == 0 {
        stats
            .findings
            .push("tx topology invalid: tx actions cannot be all GUARD".to_owned());
    }
    for act in actions {
        check_top_rule(act, &mut stats);
    }
    check_tex_segment(actions, &mut stats);
    TopologyFacts {
        findings: stats.findings,
        action_notes: stats.action_notes,
    }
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
